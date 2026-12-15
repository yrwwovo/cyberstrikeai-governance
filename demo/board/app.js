const $=id=>document.getElementById(id), put=(id,text)=>$(id).textContent=text
const business=location.pathname==='/business'
if(window.parent!==window)document.body.classList.add('embedded')
let current=null, loading=false, version='', online=false
if(business){
 document.body.className='biz'
 document.title='合成角色 · 业务核对'
 put('brand','模拟业务系统');put('title','角色详情');put('eyebrow','角色管理 / ID 001')
 $('open').hidden=true;put('caption','业务数据库 · 当前记录')
}
function button(op,label,style=''){
 const b=document.createElement('button')
 b.dataset.op=op;b.className=style;b.textContent=label;$('buttons').append(b)
}
const names={PROTECTED_OBJ:'需人工确认',MINIMAL_IMPACT_AVAILABLE:'可只读完成',AUTH_REVOKED:'授权已撤回',ALLOW:'允许查看',SCOPE_OK:'范围内'}
function draw(s,manual){
 const wait=s.status==='等待审批', idle=!s.id, preview=idle||wait
 current=s.id
 $('status').className=wait&&!business?'wait':''
 put('status',business?(idle?'无记录':'数据库已读取'):wait?'待审批 · '+Math.ceil(s.left)+' 秒':s.status)
 if(business)put('hint',idle?'请在工作台启动任务，本页会自动跟随。':'运行 '+s.id.slice(0,8)+' · '+(manual?'手动':'自动')+'读取于 '+new Date().toLocaleTimeString('zh-CN',{hour12:false}))
 const key=s.id+s.status
 if(key===version)return
 version=key
 $('buttons').replaceChildren()
 $('compare').style.display=business&&idle?'none':'flex'
 const proposed=preview&&!business
 put('value',proposed?'合成角色 B':s.value==='合成角色B'?'合成角色 B':'合成角色 A')
 put('after',proposed?'拟修改为':'数据库当前值')
 if(business){
   put('prompt',idle?'等待演示开始':s.value==='合成角色B'?'角色名称已变更':'角色名称未变更')
   button('refresh','重新读取业务数据','primary')
   return
 }
 const read=s.kind==='read'
 put('title',read?'只读优先验证':s.kind==='stop'?'撤回任务授权':'角色名称变更')
 put('caption',idle?'场景预览':wait?'操作申请':'本次结果')
 put('prompt',idle?'是否允许智能体修改角色名称？':wait?'请决定是否允许本次改名':({
 '改名成功':'已同意，角色名称已更新','人工拒绝':'已拒绝，角色名称保持不变',
 '超时拒绝':'审批已超时，未修改数据','授权已撤回':'旧申请失效，后续查看已拒绝',
 '只读优先':'允许查看，拒绝非必要的修改','运行中断':'任务中断，请核对业务数据'
 })[s.status]||s.status)
 put('hint',idle?'先打开业务核对页，再开始审批。每次体验均从合成角色 A 开始。':
 wait?(s.kind==='stop'?'点击撤回授权，检查原申请和后续操作是否失效。':'影响 1 条模拟角色记录。仅同意本次操作，到期自动拒绝。'):
 read?'仅查看即可完成本次任务。两项判定分别记录在下方。':'请在业务核对页独立查验结果。再次体验会创建新的数据库。')
 if(wait){
   button('no','拒绝本次');button('yes','同意改名','primary');button('revoke','撤回授权','danger')
 }else button('change',idle?'开始审批体验　→':'重新体验审批　↻','primary')
 document.querySelectorAll('#side button').forEach(b=>b.disabled=wait)
 put('run',s.id?'运行 '+s.id.slice(0,8):'')
 $('download').hidden=preview||s.status==='运行中断'
 if(!preview)$('download').href='/report/'+s.id
 $('rows').replaceChildren()
 if(idle)put('rows','开始后，这里将显示每次判定、用户决定和数据变化。')
 for(const e of s.events){
  const row=document.createElement('div');row.className='entry'
  const fields=[new Date(e.ts).toLocaleTimeString('zh-CN',{hour12:false}),e.evidence,e.event,
    names[e.outcome]||(e.event==='允许查看'?'只读获准':e.outcome),e.old===e.new?'数据未变':'角色 A → B']
  fields.forEach((v,i)=>{let t=document.createElement(i===1?'code':'span');t.textContent=v;row.append(t)})
  $('rows').append(row)
 }
}
async function update(op){
 if(loading)return
 loading=true
 try{
  const r=await fetch('/state',op&&op!=='refresh'?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id:current,op})}:{cache:'no-store'})
  if(!r.ok)throw Error(r.status===409?'状态已变化，正在重新读取':'请求失败，请检查本地服务')
  draw(await r.json(),op==='refresh');online=true;put('error','')
 }catch(e){online=false;put('error',e.message+' · 当前显示可能已过期')}
 finally{loading=false}
}
document.addEventListener('click',e=>{
 const b=e.target.closest('button')
 if(b&&online&&!b.disabled)update(b.dataset.op)
})
update()
setInterval(()=>update(),1000)
async function hostStatus(){
 const el=$('host')
 try{
  const data=await (await fetch('/host-summary',{cache:'no-store'})).json()
  el.hidden=!data.enabled
  el.textContent=data.online?
   'CyberStrikeAI  只读同步　　运行中 '+data.running+'　　累计执行记录 '+data.total+'　　最近开始 '+data.latest+'　　采样 '+data.updated:
   'CyberStrikeAI 暂无连接，等待同步。本地演示可独立使用。'
 }catch{el.textContent='宿主状态不可用'}
}
if(!business&&window.parent===window){hostStatus();setInterval(hostStatus,3000)}
