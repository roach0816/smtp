#!/usr/bin/env python3
"""Generate the Zabbix 7.0 and 8.0 templates served by the admin application.

Run after changing a metric or trigger (requires PyYAML):
    python3 scripts/generate-zabbix-templates.py
"""
import hashlib, pathlib, yaml
def U(s):
    h=list(hashlib.md5(('smtp-relay/'+s).encode()).hexdigest()); h[12]='4'; h[16]='89ab'[int(h[16],16)%4]; return ''.join(h)
T='SMTP relay by HTTP'; D='SMTP relay Kubernetes discovery by HTTP'
def tag(c): return [{'tag':'component','value':c}]
def prom(pattern, kind='value', label=''):
    return {'type':'PROMETHEUS_PATTERN','parameters':[pattern,kind,label],'error_handler':'DISCARD_VALUE'}
def trig(name, expr, prio, desc, scope, deps=(), opdata=None, manual=False, proto=False):
    t={'uuid':U(('tp:' if proto else 't:')+name),'expression':expr,'name':name}
    if opdata: t['opdata']=opdata
    t['priority']=prio; t['description']=desc
    if manual: t['manual_close']='YES'
    if deps: t['dependencies']=[{'name':n,'expression':e} for n,e in deps]
    t['tags']=[{'tag':'scope','value':scope}]
    return t
def item(name,key,pattern,comp,units=None,vt=None,desc='',extra=(),kind='value',label='',triggers=(),trends=None):
    i={'uuid':U('i:'+key),'name':name,'type':'DEPENDENT','key':key,'delay':'0'}
    if vt: i['value_type']=vt
    if vt in('CHAR','TEXT'): i['trends']='0'
    if units: i['units']=units
    if desc: i['description']=desc
    i['preprocessing']=[prom(pattern,kind,label),*extra]
    i['master_item']={'key':'smtp.metrics.get'}
    i['tags']=tag(comp)
    if triggers: i['triggers']=list(triggers)
    return i
f=lambda k:f'/{T}/{k}'
# --- trigger definitions, referenced as dependencies
E={}
E['nodata']=('SMTP relay: Metrics are unavailable', f"nodata({f('smtp.up')},{{$SMTP.NODATA.TIME}})=1")
E['down']=('SMTP relay: Postfix is not accepting connections', f"max({f('smtp.up')},#3)=0")
E['stall']=('SMTP relay: Mail is queued and not being delivered', f"min({f('smtp.queue.waiting')},{{$SMTP.STALL.TIME}})>0 and last({f('smtp.queue.oldest')})>{{$SMTP.STALL.TIME}} and (now()-last({f('smtp.delivery.last')}))>{{$SMTP.STALL.TIME}}")
E['agecrit']=('SMTP relay: Oldest queued message is far too old', f"min({f('smtp.queue.oldest')},5m)>{{$SMTP.QUEUE.AGE.CRIT}}")
E['agewarn']=('SMTP relay: Messages are waiting too long', f"min({f('smtp.queue.oldest')},5m)>{{$SMTP.QUEUE.AGE.WARN}}")
E['depthcrit']=('SMTP relay: Queue depth is critical', f"min({f('smtp.queue.waiting')},5m)>{{$SMTP.QUEUE.DEPTH.CRIT}}")
E['depthwarn']=('SMTP relay: Messages are queueing up', f"min({f('smtp.queue.waiting')},10m)>{{$SMTP.QUEUE.DEPTH.WARN}}")
E['certexp']=('SMTP relay: HTTPS certificate has expired', f"last({f('smtp.certificate.expiry')})<now()")
E['certwarn']=('SMTP relay: HTTPS certificate expires soon', f"(last({f('smtp.certificate.expiry')})-now())<{{$SMTP.CERT.WARN}}")
E['spoolcrit']=('SMTP relay: Queue volume is almost full', f"max({f('smtp.spool.pfree')},5m)<{{$SMTP.SPOOL.PFREE.CRIT}}")
E['spoolwarn']=('SMTP relay: Queue volume is running out of space', f"max({f('smtp.spool.pfree')},5m)<{{$SMTP.SPOOL.PFREE.WARN}}")
d=lambda *k:[E[x] for x in k]
items=[
 {'uuid':U('i:get'),'name':'SMTP relay: Get metrics','type':'HTTP_AGENT','key':'smtp.metrics.get','history':'0','value_type':'TEXT','trends':'0','timeout':'20s','url':'{$SMTP.METRICS.URL}','description':'Single scrape that feeds every other item.','tags':tag('raw')},
 item('SMTP service status','smtp.up','smtp_relay_smtp_up','service',desc='1 when Postfix answers with a ready SMTP greeting.',triggers=[
   trig(*E['nodata'],'HIGH','No metrics have been received. Check the smtp-relay pod, the smtp-relay-metrics Service, and the Zabbix proxy.','availability'),
   trig(*E['down'],'DISASTER','Postfix did not return a ready greeting for three consecutive checks. Clients cannot submit mail.','availability',d('nodata'))]),
 item('SMTP relay version','smtp.version','smtp_relay_build_info','service',vt='CHAR',kind='label',label='version',extra=[{'type':'DISCARD_UNCHANGED_HEARTBEAT','parameters':['1d']}],triggers=[
   trig('SMTP relay: Version has changed',f"last({f('smtp.version')},#1)<>last({f('smtp.version')},#2) and length(last({f('smtp.version')}))>0",'INFO','A new SMTP relay release was deployed.','notice',opdata='Version: {ITEM.LASTVALUE1}',manual=True)]),
 item('Queue: Messages awaiting delivery','smtp.queue.waiting','smtp_relay_queue_waiting_messages','queue',units='!messages',desc='Active, deferred, incoming, and maildrop messages. Held messages are excluded.',triggers=[
   trig(*E['stall'],'HIGH','Messages have been waiting continuously and nothing was handed to the upstream relay. Check SES credentials, SES account status, DNS, and outbound TCP/587.','availability',d('down','nodata'),'Waiting: {ITEM.LASTVALUE1}, oldest: {ITEM.LASTVALUE2}'),
   trig(*E['depthcrit'],'HIGH','The number of waiting messages is far above normal.','performance',d('stall','nodata'),'Waiting: {ITEM.LASTVALUE1}'),
   trig(*E['depthwarn'],'WARNING','More messages are entering the queue than are leaving it.','performance',d('depthcrit'),'Waiting: {ITEM.LASTVALUE1}')]),
 item('Queue: Oldest waiting message age','smtp.queue.oldest','smtp_relay_queue_oldest_message_age_seconds','queue',units='s',desc='Held messages are excluded.',triggers=[
   trig(*E['agecrit'],'HIGH','At least one message has been undeliverable well beyond normal retries.','performance',d('stall','nodata'),'Oldest: {ITEM.LASTVALUE1}'),
   trig(*E['agewarn'],'WARNING','At least one message has not been delivered within the expected time.','performance',d('agecrit'),'Oldest: {ITEM.LASTVALUE1}')]),
 item('Queue: Total size','smtp.queue.size','smtp_relay_queue_size_bytes','queue',units='B'),
 item('Delivery: Last successful handoff','smtp.delivery.last','smtp_relay_last_delivery_timestamp_seconds','delivery',units='unixtime',desc='Zero when no delivery was observed in the last 24 to 48 hours of logs.'),
 item('Delivery: p95 handoff delay (1h)','smtp.delivery.delay.p95','smtp_relay_delivery_delay_p95_seconds','delivery',units='s',vt='FLOAT'),
]
for o,label in [('accepted','Accepted'),('delivered','Delivered'),('deferred','Deferred attempts'),('bounced','Bounced'),('rejected','Rejected submissions')]:
  tr=[]
  if o=='bounced':
    tr=[trig('SMTP relay: Messages are bouncing',f"last({f('smtp.messages[bounced,1h]')})>{{$SMTP.BOUNCED.WARN}}",'WARNING','Permanent delivery failures can harm the SES sending reputation.','notice',opdata='Bounced (1h): {ITEM.LASTVALUE1}')]
  items.append(item(f'Messages: {label} (1h)',f'smtp.messages[{o},1h]',f'smtp_relay_messages{{outcome="{o}",window="1h"}}','delivery',units='!messages',triggers=tr))
items+= [item('Messages: Delivered (24h)','smtp.messages[delivered,24h]','smtp_relay_messages{outcome="delivered",window="24h"}','delivery',units='!messages'),
 item('Storage: Queue volume size','smtp.spool.size','smtp_relay_spool_size_bytes','storage',units='B'),
 item('Storage: Queue volume available','smtp.spool.available','smtp_relay_spool_available_bytes','storage',units='B'),
 {'uuid':U('i:pfree'),'name':'Storage: Queue volume available, %','type':'CALCULATED','key':'smtp.spool.pfree','value_type':'FLOAT','units':'%','params':'100*last(//smtp.spool.available)/last(//smtp.spool.size)','tags':tag('storage'),'triggers':[
   trig(*E['spoolcrit'],'HIGH','Postfix stops accepting mail when its queue volume fills up.','capacity',opdata='Available: {ITEM.LASTVALUE1}'),
   trig(*E['spoolwarn'],'WARNING','The filesystem holding the Postfix queue is filling up.','capacity',d('spoolcrit'),'Available: {ITEM.LASTVALUE1}')]},
 item('HTTPS certificate expiry','smtp.certificate.expiry','smtp_relay_certificate_expiry_timestamp_seconds','certificate',units='unixtime',triggers=[
   trig(*E['certexp'],'AVERAGE','The administration certificate has expired.','security',manual=False),
   trig(*E['certwarn'],'WARNING','cert-manager has not renewed the administration certificate in time.','security',d('certexp'))]),
]
def lld(name,key,pattern,path,protos):
    return {'uuid':U('l:'+key),'name':name,'type':'DEPENDENT','key':key,'delay':'0','item_prototypes':protos,'master_item':{'key':'smtp.metrics.get'},
     'lld_macro_paths':[{'lld_macro':path[0],'path':path[1]}],
     'preprocessing':[{'type':'PROMETHEUS_TO_JSON','parameters':[pattern]},{'type':'DISCARD_UNCHANGED_HEARTBEAT','parameters':['1h']}]}
def proto(name,key,pattern,comp,units=None,triggers=()):
    i=item(name,key,pattern,comp,units); i['uuid']=U('ip:'+key)
    if triggers: i['trigger_prototypes']=list(triggers)
    return i
# value changes make the JSON differ each scrape; keep only the label for LLD.
def js(label): return {'type':'JAVASCRIPT','parameters':["return JSON.stringify(JSON.parse(value).map(function (m) { return { '%s': m.labels['%s'] }; }));"%(label,label)]}
llds=[]
for (n,k,metric,label,macro,protos) in [
 ('Postfix queue discovery','smtp.queue.discovery','smtp_relay_queue_messages','queue','{#QUEUE}',[proto('Queue [{#QUEUE}]: Messages','smtp.queue.messages[{#QUEUE}]','smtp_relay_queue_messages{queue="{#QUEUE}"}','queue','!messages')]),
 ('Issue category discovery','smtp.issue.discovery','smtp_relay_issues','category','{#CATEGORY}',[proto('Issues [{#CATEGORY}]: Events (1h)','smtp.issues["{#CATEGORY}"]','smtp_relay_issues{category="{#CATEGORY}"}','issues','!events',[
   trig('SMTP relay: {#CATEGORY}',f"last({f('smtp.issues[\"{#CATEGORY}\"]')})>{{$SMTP.ISSUES.WARN:\"{{#CATEGORY}}\"}}",'WARNING','Postfix logged more events of this kind in the last hour than expected. Set {$SMTP.ISSUES.WARN:"<category>"} to tune one category.','notice',opdata='Events (1h): {ITEM.LASTVALUE1}',proto=True)])]),
 ('Metric collector discovery','smtp.collector.discovery','smtp_relay_collector_success','collector','{#COLLECTOR}',[proto('Collector [{#COLLECTOR}]: Status','smtp.collector[{#COLLECTOR}]','smtp_relay_collector_success{collector="{#COLLECTOR}"}','service',None,[
   trig('SMTP relay: Collector {#COLLECTOR} is failing',f"max({f('smtp.collector[{#COLLECTOR}]')},10m)=0",'AVERAGE','Related metrics are missing, so their alerts cannot fire. Check the smtp-admin container logs.','availability',proto=True)])]),
]:
    l=lld(n,k,metric,(macro,f"$.{label}"),protos); l['preprocessing'].insert(1,js(label)); llds.append(l)
macros=[('{$SMTP.METRICS.URL}','http://smtp-relay-metrics.smtp.svc.cluster.local:9154/metrics','Metrics endpoint. Set automatically on discovered hosts.'),
('{$SMTP.NODATA.TIME}','5m','Alert when no metrics arrive for this long.'),
('{$SMTP.STALL.TIME}','15m','Alert when mail waits this long without any successful delivery.'),
('{$SMTP.QUEUE.AGE.WARN}','15m','Oldest waiting message age, warning.'),('{$SMTP.QUEUE.AGE.CRIT}','1h','Oldest waiting message age, high.'),
('{$SMTP.QUEUE.DEPTH.WARN}','25','Waiting messages, warning.'),('{$SMTP.QUEUE.DEPTH.CRIT}','100','Waiting messages, high.'),
('{$SMTP.BOUNCED.WARN}','5','Bounced messages per hour.'),
('{$SMTP.ISSUES.WARN}','10','Classified issue events per hour. Override per category with a macro context.'),
('{$SMTP.ISSUES.WARN:"Upstream authentication failure"}','0','Any authentication failure means the SES credentials need attention.'),
('{$SMTP.ISSUES.WARN:"Untrusted SMTP client"}','50','Rejected clients are expected occasionally.'),
('{$SMTP.CERT.WARN}','14d','Remaining certificate lifetime.'),
('{$SMTP.SPOOL.PFREE.WARN}','15','Queue volume free space, %, warning.'),('{$SMTP.SPOOL.PFREE.CRIT}','5','Queue volume free space, %, high.')]
def graph(name,its,**kw):
    return {'uuid':U('g:'+name),'name':name,**kw,'graph_items':[{'sortorder':str(n),**({'drawtype':dt} if dt else {}),'color':c,'calc_fnc':'ALL','item':{'host':T,'key':k}} for n,(k,c,dt) in enumerate(its)]}
graphs=[graph('SMTP relay: Queue depth',[('smtp.queue.waiting','C0392B','FILLED_REGION'),],ymin_type_1='FIXED'),
 graph('SMTP relay: Oldest waiting message',[('smtp.queue.oldest','D68910','FILLED_REGION')],ymin_type_1='FIXED'),
 graph('SMTP relay: Message outcomes (1h)',[('smtp.messages[delivered,1h]','1E8449','BOLD_LINE'),('smtp.messages[accepted,1h]','2E86C1',None),('smtp.messages[deferred,1h]','D68910',None),('smtp.messages[bounced,1h]','C0392B',None),('smtp.messages[rejected,1h]','7D3C98',None)],ymin_type_1='FIXED'),
 graph('SMTP relay: SES handoff delay',[('smtp.delivery.delay.p95','2E86C1','BOLD_LINE')],ymin_type_1='FIXED')]
dash={'uuid':U('d'),'name':'SMTP relay','pages':[{'widgets':[]}]}
for n,g in enumerate(graphs):
    dash['pages'][0]['widgets'].append({'type':'graph',**({'x':str(36)} if n%2 else {}),**({'y':'6'} if n>1 else {}),'width':'36','height':'6','fields':[{'type':'GRAPH','name':'graphid.0','value':{'host':T,'name':g['name']}},{'type':'STRING','name':'reference','value':'SMTP'+'ABCD'[n]}]})
main={'uuid':U('T'),'template':T,'name':T,'description':'Monitors the Postfix-to-SES relay through the smtp-relay-metrics Service: queue depth, message age, stalled delivery, bounces, issue categories, queue volume, and certificate expiry.','groups':[{'name':'Templates/Applications'}],'items':items,'discovery_rules':llds,'tags':[{'tag':'class','value':'application'},{'tag':'target','value':'smtp-relay'}],'macros':[{'macro':m,'value':v,'description':x} for m,v,x in macros],'dashboards':[dash]}
JS='''var list = JSON.parse(value);
if (!Array.isArray(list.items)) {
    throw 'Unexpected Kubernetes API response';
}
return JSON.stringify(list.items.map(function (service) {
    var ports = service.spec.ports || [];
    var port = ports.filter(function (p) { return p.name === 'metrics'; })[0] || ports[0];
    var address = service.metadata.name + '.' + service.metadata.namespace + '.svc.{$SMTP.CLUSTER.DOMAIN}';
    var balancer = service.status && service.status.loadBalancer && service.status.loadBalancer.ingress;
    if (service.spec.type === 'LoadBalancer' && balancer && balancer.length) {
        address = balancer[0].ip || balancer[0].hostname || address;
    }
    var labels = service.metadata.labels || {};
    return {
        '{#KUBE.NAMESPACE}': service.metadata.namespace,
        '{#SMTP.RELEASE}': labels['app.kubernetes.io/instance'] || service.metadata.name,
        '{#SMTP.METRICS.URL}': 'http://' + address + ':' + port.port + '/metrics'
    };
}));'''
disc={'uuid':U('D'),'template':D,'name':D,'description':'Link to the host that already carries the Kubernetes templates. It reuses {$KUBE.API.URL} and {$KUBE.API.TOKEN} to find SMTP relay metrics Services, and creates a monitored host for each one.','groups':[{'name':'Templates/Applications'}],
 'discovery_rules':[{'uuid':U('l:kube'),'name':'SMTP relay discovery','type':'HTTP_AGENT','key':'smtp.kube.discovery','delay':'5m','timeout':'20s','url':'{$KUBE.API.URL}/api/v1/services','query_fields':[{'name':'labelSelector','value':'app.kubernetes.io/name=smtp-relay,app.kubernetes.io/component=metrics'}],'headers':[{'name':'Authorization','value':'Bearer {$KUBE.API.TOKEN}'}],'description':'Finds Services labelled app.kubernetes.io/name=smtp-relay and app.kubernetes.io/component=metrics.',
  'host_prototypes':[{'uuid':U('hp'),'host':'SMTP relay {#KUBE.NAMESPACE} {#SMTP.RELEASE}','name':'SMTP relay: {#KUBE.NAMESPACE}/{#SMTP.RELEASE}','group_links':[{'group':{'name':'Applications'}}],'templates':[{'name':T}],'macros':[{'macro':'{$SMTP.METRICS.URL}','value':'{#SMTP.METRICS.URL}'}],'tags':[{'tag':'kubernetes-namespace','value':'{#KUBE.NAMESPACE}'},{'tag':'service','value':'smtp-relay'}]}],
  'preprocessing':[{'type':'JAVASCRIPT','parameters':[JS]},{'type':'DISCARD_UNCHANGED_HEARTBEAT','parameters':['1h']}]}],
 'tags':[{'tag':'class','value':'software'},{'tag':'target','value':'smtp-relay'}],'macros':[{'macro':'{$SMTP.CLUSTER.DOMAIN}','value':'cluster.local','description':'Kubernetes cluster DNS domain.'}]}
G='a571c0d144b14fd4a87a9d9b2aa9fcd6'

base={'version':'7.0','template_groups':[{'uuid':G,'name':'Templates/Applications'}],'host_groups':[{'uuid':G,'name':'Applications'}],'templates':[main,disc],'graphs':graphs}

# --- Zabbix 8.0 edition -----------------------------------------------------
# Same UUIDs, keys, and trigger names as the 7.0 edition, so importing it over
# the older one updates it in place and keeps history and discovered hosts.
import copy
main8,disc8=copy.deepcopy(main),copy.deepcopy(disc)
VENDOR={'name':'smtp-relay','version':'8.0-1'}
TLS_JS="""var params = JSON.parse(value);
var verify = String(params.tls_verify).trim().toLowerCase();
if (['none', 'peer', 'full'].indexOf(verify) === -1) {
    verify = 'full';
}
if (!params.url || params.url.indexOf('{$') === 0 || !params.token || params.token.indexOf('{$') === 0) {
    throw 'Set {$' + 'KUBE.API.URL} and {$' + 'KUBE.API.TOKEN} on this host.';
}
if (verify !== 'none' && !/^https:\\/\\//i.test(params.url)) {
    throw 'TLS verification is enabled, but {$' + 'KUBE.API.URL} does not use https.';
}
var request = new HttpRequest({
    SSLVerifyPeer: verify !== 'none',
    SSLVerifyHost: verify === 'full'
});
if (params.proxy && params.proxy.indexOf('{$') !== 0) {
    request.setProxy(params.proxy);
}
request.addHeader('Authorization: Bearer ' + params.token);
var response = request.get(params.url.replace(/\\/+$/, '') + '/api/v1/services?labelSelector=' + encodeURIComponent(params.selector));
if (request.getStatus() !== 200) {
    throw 'Kubernetes API returned HTTP ' + request.getStatus();
}
return response;"""
rule=disc8['discovery_rules'][0]
prototypes,pre=rule.pop('host_prototypes'),rule.pop('preprocessing')
for k in ('url','query_fields','headers'): rule.pop(k)
rule.update({'type':'SCRIPT','params':TLS_JS,'host_prototypes':prototypes,
 'parameters':[{'name':'url','value':'{$KUBE.API.URL}'},{'name':'token','value':'{$KUBE.API.TOKEN}'},{'name':'proxy','value':'{$KUBE.HTTP.PROXY}'},{'name':'tls_verify','value':'{$HTTP.TLS.VERIFY:"SMTP relay"}'},{'name':'selector','value':'app.kubernetes.io/name=smtp-relay,app.kubernetes.io/component=metrics'}],
 'preprocessing':pre})
def cfg(label,section=None,prio=None,desc=None,required=False,options=None):
    c={'type':'LIST' if options else 'TEXT'}
    if prio: c['priority']=str(prio)
    if section and not required: c['section_name']=section  # required fields stay visible
    c['label']=label
    if desc: c['description']=desc
    if required: c['required']='YES'
    if options: c['options']=[{'value':v,'text':t} for v,t in options]
    return c
disc8['macros']=[
 {'macro':'{$HTTP.TLS.VERIFY}','value':'full','description':'Kubernetes API certificate verification: none, peer, or full. Override for this template only with the context "SMTP relay".','config':cfg('TLS certificate verification','Advanced connection',5,'Disable only for a Kubernetes API certificate that the Zabbix server or proxy cannot trust.',options=[('full','Full verification'),('peer','Certificate chain only'),('none','Disabled')])},
 {'macro':'{$KUBE.API.TOKEN}','type':'SECRET_TEXT','description':'Service account bearer token.','config':cfg('API token','Connection',2,'The token used by the Kubernetes templates.',True)},
 {'macro':'{$KUBE.API.URL}','value':'https://kubernetes.default.svc','description':'Kubernetes API endpoint URL.','config':cfg('Kubernetes API URL','Connection',1,'For example https://kubernetes.default.svc from inside the cluster.',True)},
 {'macro':'{$KUBE.HTTP.PROXY}','description':'HTTP proxy for Kubernetes API requests. Leave empty for a direct connection.','config':cfg('HTTP proxy','Advanced connection',4)},
 {'macro':'{$SMTP.CLUSTER.DOMAIN}','value':'cluster.local','description':'Kubernetes cluster DNS domain.','config':cfg('Cluster DNS domain','Advanced connection',3)}]
LABELS={'{$SMTP.METRICS.URL}':('Metrics URL','Connection',True),'{$SMTP.NODATA.TIME}':('No data for','Availability',False),'{$SMTP.STALL.TIME}':('Delivery stalled after','Availability',False),
 '{$SMTP.QUEUE.AGE.WARN}':('Oldest message age, warning','Queue',False),'{$SMTP.QUEUE.AGE.CRIT}':('Oldest message age, high','Queue',False),'{$SMTP.QUEUE.DEPTH.WARN}':('Waiting messages, warning','Queue',False),'{$SMTP.QUEUE.DEPTH.CRIT}':('Waiting messages, high','Queue',False),
 '{$SMTP.BOUNCED.WARN}':('Bounced messages per hour','Delivery',False),'{$SMTP.ISSUES.WARN}':('Issue events per hour','Delivery',False),'{$SMTP.CERT.WARN}':('Certificate lifetime left','Certificate and storage',False),
 '{$SMTP.SPOOL.PFREE.WARN}':('Free space %, warning','Certificate and storage',False),'{$SMTP.SPOOL.PFREE.CRIT}':('Free space %, high','Certificate and storage',False)}
SECTIONS=['Connection','Availability','Queue','Delivery','Certificate and storage']
for n,m in enumerate(main8['macros']):
    if m['macro'] in LABELS:
        l,sec,req=LABELS[m['macro']]; m['config']=cfg(l,sec,(SECTIONS.index(sec)+1)*10+n,m['description'],req)
def ordered(t,readme):
    keep=['uuid','template','name','description']
    o={k:t[k] for k in keep}; o.update({'wizard_ready':'YES','readme':readme,'vendor':VENDOR}); o.update({k:v for k,v in t.items() if k not in keep}); return o
main8=ordered(main8,"""## Overview

Monitors the Postfix-to-SES relay: queue depth, message age, stalled delivery, bounces, issue categories, queue volume, and certificate expiry.

## Setup

Link `SMTP relay Kubernetes discovery by HTTP` to the Kubernetes host instead to create this host automatically. To add it by hand, set the metrics URL of the `smtp-relay-metrics` Service.
""")
disc8=ordered(disc8,"""## Overview

Finds SMTP relay metrics Services through the Kubernetes API and creates a monitored host for each one.

## Setup

Link this template to the host that carries `Kubernetes Cluster by HTTP` or the older Kubernetes templates. It uses the same API URL and token. Certificate verification follows `{$HTTP.TLS.VERIFY}`.
""")
main8['valuemaps']=[{'uuid':U('vm'),'name':'Service status','mappings':[{'value':'0','newvalue':'Down'},{'value':'1','newvalue':'Up'}]}]
for i in main8['items']:
    if i['key']=='smtp.up': i['valuemap']={'name':'Service status'}
I=lambda n,v:{'type':'INTEGER','name':n,'value':str(v)}
S=lambda n,v:{'type':'STRING','name':n,'value':str(v)}
IT=lambda n,k:{'type':'ITEM','name':n,'value':{'host':T,'key':k}}
refs=iter('SMT'+a+b for a in 'ABC' for b in 'ABCDEFGH')
def w(type,x,y,width,height,fields,name=None):
    o={'type':type}
    if name: o['name']=name
    if x: o['x']=str(x)
    if y: o['y']=str(y)
    o['width'],o['height']=str(width),str(height)
    o['fields']=sorted(fields,key=lambda f:f['name']); return o
def thr(*pairs): return [f for n,(c,v) in enumerate(pairs) for f in (S(f'thresholds.{n}.color',c),S(f'thresholds.{n}.threshold',v))]
OK,WARN,BAD='3BC97D','FCCB1D','E65660'
def card(x,name,key,extra=(),size=32):  # value only; the widget name says what it is
    return w('item',x,0,12,3,[IT('itemid.0',key),I('show.0',2),I('decimal_places',0),I('units_show',0 if 'messages' in key or key=='smtp.queue.waiting' else 1),I('value_size',size),*extra],name)
def line(x,y,name,series,triggers=1):
    f=[S('reference',next(refs)),I('righty',0),I('simple_triggers',triggers),I('working_time',0),I('legend_statistic',1),S('lefty_min','0')]
    for n,(k,c) in enumerate(series): f+=[S(f'ds.{n}.color.0',c),I(f'ds.{n}.dataset_type',0),IT(f'ds.{n}.itemids.0',k),I(f'ds.{n}.width',2)]
    return w('svggraph',x,y,36,5,f,name)
def comb(x,y,name,pattern,regsub,*t): return w('honeycomb',x,y,36,4,[S('items.0',pattern),S('primary_label','{{ITEM.NAME}.regsub("^[^\\[]+\\[(.*)\\]", "\\1")}'),S('reference',next(refs)),I('interpolation',0),I('secondary_label_decimal_places',0),I('secondary_label_units_show',0),*thr(*t)],name)
widgets=[card(0,'SMTP service','smtp.up',thr((BAD,0),(OK,1))),card(12,'Waiting messages','smtp.queue.waiting',thr((OK,0),(WARN,26),(BAD,101))),card(24,'Oldest waiting message','smtp.queue.oldest',[*thr((OK,0),(WARN,901),(BAD,3601))]),card(36,'Delivered (24h)','smtp.messages[delivered,24h]'),card(48,'Last SES handoff','smtp.delivery.last',size=11),
 w('gauge',60,0,12,3,[IT('itemid.0','smtp.spool.pfree'),S('min','0'),S('max','100'),I('decimal_places',0),I('angle',180),I('show.0',2),I('show.1',5),I('th_show_arc',1),*thr((BAD,0),(WARN,5),(OK,15))],'Queue volume free'),
 w('problems',0,3,72,4,[S('reference',next(refs)),I('show_opdata',1)],'Active problems'),
 line(0,7,'Queue depth',[('smtp.queue.waiting','E65660')]),line(36,7,'Oldest waiting message',[('smtp.queue.oldest','F0A030')]),
 line(0,12,'Message outcomes (1h)',[('smtp.messages[delivered,1h]','3BC97D'),('smtp.messages[accepted,1h]','4FC3F7'),('smtp.messages[deferred,1h]','F0A030'),('smtp.messages[bounced,1h]','E65660'),('smtp.messages[rejected,1h]','AB7DF6')],0),line(36,12,'SES handoff delay (p95)',[('smtp.delivery.delay.p95','4FC3F7')],0),
 comb(0,17,'Postfix queues','Queue [*]: Messages','',(OK,0),(WARN,26),(BAD,101)),comb(36,17,'Issues in the last hour','Issues [*]: Events (1h)','',(OK,0),(WARN,1),(BAD,11)),
 w('itemcard',0,21,36,3,[IT('itemid.0','smtp.queue.waiting'),I('sections.0',3),I('sections.1',0),I('sections.2',9),I('sections.3',5),S('sparkline.color','E65660')],'Queue depth details'),
 w('itemcard',36,21,36,3,[IT('itemid.0','smtp.delivery.last'),I('sections.0',3),I('sections.1',0),I('sections.2',9),I('sections.3',5)],'Last SES handoff details')]
main8['dashboards']=[{'uuid':U('d'),'name':'SMTP relay','pages':[{'widgets':widgets}]}]
base8={**base,'version':'8.0','templates':[main8,disc8]}

class Dm(yaml.SafeDumper):
    def ignore_aliases(self,d): return True
Dm.add_representer(str,lambda s,x:s.represent_scalar('tag:yaml.org,2002:str',x,style='|' if '\n' in x else ("'" if x[:1].isdigit() else None)))
directory=pathlib.Path(__file__).resolve().parent.parent/'admin/cmd/smtp-admin/zabbix'
for export in (base,base8):
    (directory/f"smtp-relay-zabbix-{export['version']}.yaml").write_text(yaml.dump({'zabbix_export':export},Dumper=Dm,sort_keys=False,allow_unicode=True,width=1000))
