const $=id=>document.getElementById(id)
const esc=x=>String(x??'—').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'","&#39;")
const at=ts=>ts?new Date(ts*1000).toLocaleString('sv-SE'):'—'
const tag=(s,c='')=>'<span class="tag '+c+'">'+esc(s)+'</span>'
const link=(url,title,cls='')=>'<a class="btn '+cls+'" href="'+url+'">'+title+'</a>'
const btn=(id,title,c='')=>'<button class="'+c+'" data-act="'+esc(id)+'">'+title+'</button>'
const item=(left,right)=>'<div class="item"><span>'+left+'</span>'+right+'</div>'
const row=(...cells)=>'<tr>'+cells.map(v=>'<td>'+v+'</td>').join('')+'</tr>'
function table(labels,rows,empty='暂无记录'){
 return '<div class="scroll"><table><thead><tr>'+labels.split(' ').map(x=>'<th>'+x+'</th>').join('')+'</tr></thead><tbody>'+rows.join('')+'</tbody></table></div>'+(rows.length?'':'<div class="empty">'+empty+'</div>')
}
function panel(title,desc,body,more=''){
 return '<section class="panel"><div class="head"><div><h2>'+title+'</h2><p>'+desc+'</p></div>'+more+'</div>'+body+'</section>'
}
const route=location.pathname, host='cyberstrikeai'
const paths=['M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z','M8 3h8v6H8zM3 16h7v5H3zM14 16h7v5h-7zM12 9v4M6 16v-3h12v3','M4 4h16v6H4zM4 14h16v6H4zM7 7h2M7 17h2','M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM8 12l3 3 5-6','M5 3h14v18H5zM9 8h6M9 12h6M9 16h4']
const descriptions=['从宿主记录追踪治理决定，并核对动作是否实际执行。','管理只读采集器和本机审计上报通道。','仅展示治理相关的脱敏事件。已完成指调用结束，不代表业务操作已执行。','独立模拟库 · 使用本地治理服务审批，决定仅用于本次演示。','从本地 SQLite 重新读取最近 50 次模拟运行，按编号复核证据。']
document.querySelectorAll('nav a').forEach((a,i)=>{
 if(a.pathname===route){
  a.className='on';document.title='AGL · '+a.textContent
  $('here').textContent=$('name').textContent=a.textContent;$('desc').textContent=descriptions[i]
 }
 a.insertAdjacentHTML('afterbegin','<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"><path d="'+paths[i]+'"/></svg>')
})
let data,historyRows=[],filter='all',previous='',busy=false,until=0
const verdicts={allow:['允许','green'],deny:['拒绝','red'],approve:['需人工审批','amber'],intact:['校验完整','green'],broken:['校验异常','red'],revoked:['撤回','red'],expired:['到期','amber']}
const kinds={guard:'受控请求',verify:'流水校验',confirm:'审批确认',revoke:'撤回授权',reject:'拒绝申请',check:'策略判定',report:'外部上报'}
const states={completed:'已完成',failed:'失败',running:'运行中',blocked:'被阻止',received:'已接收',cancelled:'已取消',orphaned:'已中断'}
function decision(e){return tag(...(verdicts[e.decision]||['未记录']))}
function executed(x){return x==null?'—':x?tag('已执行','green'):tag('未执行','amber')}
const agent=id=>data.agents.find(a=>a.id===id)
const online=()=>data.host.online&&data.ts-data.host.sampled<30&&agent(host).enabled
function health(a){
 if(!a.enabled)return tag('已暂停')
 if(a.id===host)return online()?tag('● 已连接','green'):tag('未连接','amber')
 return a.seen?tag('已收报','blue'):tag('待上报')
}
function latest(){
 return data.logs.find(l=>l.result==='ok')
}
function events(rows){
 return table('发生时间 智能体 事件类型 证据编号 调用状态 治理判定 业务动作 复核',rows.map(e=>row(
 at(e.occurred).slice(5),esc(agent(e.agent).name),kinds[e.kind]||'未知','<code>'+esc(e.evidence||(e.kind==='report'?e.ref.slice(0,10):'—'))+'</code>',states[e.outcome]||'未知',decision(e),executed(e.executed),btn('event:'+data.events.indexOf(e),'详情 ↗'))),'尚未收到治理事件，可在接入管理中检查同步状态。')
}
function syncLogs(){
 return panel('同步日志','最近 12 次采样，新增仅统计本地首次收到的治理记录。',table('采样时间 状态 宿主执行记录 运行中 本次新增',data.logs.map(l=>row(at(l.ts),l.result==='ok'?tag('成功','green'):esc(l.result),esc(l.total),esc(l.running),l.result==='ok'?'+'+l.delta:'—'))))
}
function summary(){
 const h=agent(host),ok=online(),sample=latest()
 const metric=(n,v,u)=>'<div class="metric"><small>'+n+'</small><strong>'+v+'</strong><small>'+u+'</small></div>'
 return '<div class="metrics">'+metric('已登记智能体',data.agents.length,'启用 '+data.agents.filter(a=>a.enabled).length+' 个数据源')+
 metric('宿主累计执行记录',ok?Number(data.host.total).toLocaleString('en-US'):'—','CyberStrikeAI · 全部工具')+
 metric('本地宿主审计记录',h.records,'仅 AGL 工具 · 去重后')+
 metric('宿主运行中记录',ok?data.host.running:'—',ok?'最近采样 '+data.host.updated:'暂未获得当前状态')+'</div>'+
 panel('最近治理事件','来自已登记的智能体。点击详情可查看证据编号和来源。',events(data.events.slice(0,6)),'<div class="actions">CyberStrikeAI '+health(h)+link('/audit','查看审计 ↗')+'</div>')+
 '<div class="split">'+panel('数据源状态','',item('<div class="label"><span class="avatar">CS</span><b>CyberStrikeAI</b></div>',health(h))+
 item('最近成功同步',at(h.seen))+item('只读同步',ok?'每 10 秒':esc(h.enabled?data.host.reason||'重新连接中':'已暂停')),link('/agents','管理接入'))+
 panel('本地演示','与宿主记录分开保存。',item('<div><b>角色名称变更</b><p>同意、拒绝、撤回和超时验证</p></div>',link('/approval','进入审批','primary'))+
 item('历史结果与证据',link('/history','运行报告')))+'</div>'
}
function agents(){
 return panel('智能体列表','内置采集器只读。其他智能体需主动上报，登记后不会自动获得任务控制权。',table('名称 接入方式 状态 治理记录 最近成功时间 管理',data.agents.map(a=>row(
 '<div class="label"><span class="avatar">'+esc(a.name.slice(0,2).toUpperCase())+'</span><b>'+esc(a.name)+'</b></div>',
 a.id===host?'SSH · 只读审计':'HTTP · 本机上报',health(a),a.records,at(a.seen),'<div class="actions">'+btn('agent:'+a.id,'详情')+btn((a.enabled?'pause':'resume')+':'+a.id,a.enabled?'暂停':'启用')+'</div>'))))+
 panel('CyberStrikeAI 连接诊断','仅采集审计字段，原始输入、对话和审批凭据留在宿主。',item('数据源','<code>conversations.db / tool_executions</code>')+
 item('连接状态',online()?'读取成功，10 秒自动同步':esc(agent(host).enabled?data.host.reason||'等待采样':'已暂停'))+
 item('采集策略','最近 100 条候选记录 · 按宿主记录指纹去重'),btn('sync:'+host,'立即同步'))+syncLogs()
}
function audit(){
 const arch=data.archive
 const source='<select id="source" aria-label="选择智能体"><option value="all">全部智能体</option>'+data.agents.map(a=>'<option value="'+a.id+'" '+(a.id===filter?'selected':'')+'>'+esc(a.name)+'</option>').join('')+'</select>'
 return panel('审计事件','最近 200 条。时间为本机时区，外部上报使用接收时间。',events(data.events.filter(e=>filter==='all'||filter===e.agent)),source)+
 (arch?panel('历史实机对话核对','独立读取本地归档的 CyberStrikeAI 对话。相同证据编号可跨会话重复，匹配不代表身份认证。',table('原始动作 证据编号 当时判定 当时执行状态 宿主字段核对',arch.items.map(e=>{
 const hits=data.events.filter(r=>r.agent===host&&r.evidence===e.ref&&r.decision===e.decision&&r.executed===Number(e.executed))
 return row(esc(e.action),esc(e.ref),decision(e),executed(e.executed),hits.length===1?tag('三项一致','green'):hits.length?tag('多条匹配','amber'):'无匹配')
 }))+'<div class="note">原文 SHA-256　<code>'+arch.hash+'</code></div>'):'')
}
function historyPage(){
 return panel('运行归档','业务值从本地演示库读回，运行时间按本机时区显示。',table('开始时间 运行编号 场景 末次事件 结果 当前记录 复核',historyRows.map((x,i)=>{
 const e=x.events.at(-1)
 return row(at(Date.parse(x.events[0].ts)/1000),'<code>'+x.id.slice(0,10)+'</code>',esc(e.scenario),esc(e.event),esc(e.outcome),esc(e.new),btn('run:'+i,'查看流水'))
 })))
}
function dialog(title,html){
 $('mt').textContent=title;$('detail').innerHTML=html
 if(!$('modal').open)$('modal').showModal()
}
$('close').onclick=()=>$('modal').close()
$('modal').onclose=()=>$('detail').replaceChildren()
function notify(msg){
 $('notice').hidden=false;$('notice').textContent=msg;until=Date.now()+4500
}
async function call(path,body){
 const res=await fetch(path,body?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}:{})
 const json=await res.json().catch(()=>({}))
 if(!res.ok)throw Error(json.error||'请求失败，请刷新后重试')
 return json
}
function secret(r){
 dialog('保存接入凭据','<p>请在非投影环境保存。关闭后无法再次查看，丢失时请轮换。</p><pre>'+location.origin+'/api/inbox/'+r.id+'</pre><details><summary>显示一次性可见的接入密钥</summary><pre>'+esc(r.token)+'</pre></details><p>仅供本机客户端提交脱敏审计事件。密钥不写入日志。</p>')
}
async function handle(action){
 const [op,id]=action.split(':')
 if(op==='new'){
  dialog('登记智能体','<form id="newAgent"><label>智能体名称<input required maxlength="40" minlength="2" placeholder="输入唯一的展示名称"></label><p>接入方式为本机 HTTP 审计上报。创建后分配独立端点与密钥，仅允许提交匿名事件编号和治理决定。</p><button class="primary">创建接入</button><p id="formError"></p></form>')
  $('newAgent').onsubmit=async e=>{
   e.preventDefault()
   try{secret(await call('/api/agents',{name:e.target.querySelector('input').value}));refresh()}catch(err){$('formError').textContent=err.message}
  };return
 }
 if(op==='event'){
  const e=data.events[id]
  return dialog('审计记录详情',item('智能体',esc(agent(e.agent).name))+item('接入来源',e.agent===host?'CyberStrikeAI 宿主库 · 只读':'本机客户端主动上报')+
  item('记录指纹 / 上报编号','<code>'+esc(e.ref)+'</code>')+item('时间',at(e.occurred))+item('调用状态',states[e.outcome]||'未知')+item('证据编号',esc(e.evidence))+
  item('治理判定',decision(e))+item('实际执行',executed(e.executed))+'<p>“已完成”表示工具返回了结果。只有业务动作字段明确为已执行，才说明该动作实际发出。空值表示来源没有提供该信息。</p>')
 }
 if(op==='run'){
  const x=historyRows[id]
  return dialog('本地模拟运行','<code>'+x.id+'</code>'+x.events.map(e=>item(esc(e.event)+' · '+esc(e.evidence),esc(e.outcome))).join('')+(x.report?link('/report/'+x.id,'下载原报告'):'报告尚未生成'))
 }
 if(op==='agent'){
  const a=agent(id)
  return dialog(a.name,item('状态',health(a))+item('已保存记录',a.records)+item('最近一次成功',at(a.seen))+(id===host?
   '<p>仅从已配置的宿主读取脱敏治理记录。暂停会停止采样，保留历史记录，不会中止宿主任务。</p>'+link('/audit','核对实机记录'):
   '<p>POST · application/json · Authorization: Bearer 接入密钥</p><pre>'+location.origin+'/api/inbox/'+id+'</pre><pre>{"ref":"audit-001","decision":"deny"}</pre><p>决定可取 allow、deny、approve、expired 或 revoked。每条事件使用独立编号。</p>'+btn('rotate:'+id,'轮换密钥')))
 }
 if(op==='rotate'&&!confirm('旧密钥将立即失效。确定轮换吗？'))return
 const r=await call('/api/agents/'+id,{op})
 if(r.token)secret(r)
 else notify(op==='sync'?'已请求同步，请核对最新采样时间。':op==='pause'?'采集已暂停，历史记录保留。':'接入已启用。')
 await refresh()
}
document.addEventListener('click',e=>{
 const b=e.target.closest('[data-act]')
 if(b)handle(b.dataset.act).catch(err=>notify(err.message))
})
document.addEventListener('change',e=>{if(e.target.id==='source'){filter=e.target.value;e.target.blur();previous='';refresh()}})
async function refresh(){
 if(busy)return
 busy=true
 try{
  const fresh=await call('/api/console')
  if(route==='/'||route==='/audit'){
   const local=route==='/'?await call('/state'):null
   const [label,sentence,color,url]=governanceLine(fresh,local)
   const status=$('governance')
   const html=tag(label,color)+'<strong>'+esc(sentence)+'</strong><a href="'+url+'">'+({'/agents':'连接诊断','/audit':'核对记录','/approval':'处理申请'})[url]+' ↗</a>'
   if(status.dataset.summary!==sentence){status.innerHTML=html;status.dataset.summary=sentence}
   status.hidden=false
  }
  $('service').className='on';$('service').textContent='后端服务正常'
  $('stamp').textContent='本机时间　'+at(fresh.ts)
  if(Date.now()>until)$('notice').hidden=true
  if(route==='/approval')return
  if(route==='/history')historyRows=(await call('/api/history')).items
  if(document.activeElement?.id==='source')return
  data=fresh
  const page=({'/':summary,'/agents':agents,'/history':historyPage,'/audit':audit})[route]()
  if(previous!==page){$('view').innerHTML=page;previous=page}
 }catch(e){$('governance').hidden=true;$('service').className='';$('service').textContent='服务异常';notify('无法刷新，当前内容可能已过期。'+e.message)}
 finally{busy=false}
}
$('ops').innerHTML=route==='/agents'?btn('new','＋ 登记智能体','primary'):route==='/approval'?link('/business','业务核对页 ↗'):route==='/'?link('/agents','管理接入')+link('/approval','进入审批工作台 →','primary'):''
if(route==='/approval'){
 $('ops').querySelector('a').target='_blank'
 $('view').innerHTML='<iframe src="/demo" title="本地审批"></iframe>'
}
refresh();setInterval(refresh,3000)
