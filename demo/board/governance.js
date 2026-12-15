// Only interpret governance fields. A historical decision never establishes a live pending request.
function governanceLine(data, local) {
  const source = data.agents.find(a => a.id === 'cyberstrikeai')
  const sample = data.host
  if (local?.status === '等待审批' && local.left > 0)
    return ['本地模拟', '角色改名正在等待人工确认，超时将自动拒绝。', 'amber', '/approval']
  if (!source?.enabled)
    return ['CyberStrikeAI', '审计同步已暂停，当前仅显示历史记录。', 'amber', '/agents']
  if (!sample?.online)
    return ['CyberStrikeAI', '审计连接不可用，暂时无法确认最新治理结果。', 'amber', '/agents']
  if (!Number.isFinite(sample.sampled) || data.ts - sample.sampled >= 30)
    return ['CyberStrikeAI', '采样已过期，请检查审计连接。', 'amber', '/agents']
  const event = data.events.find(e => e.agent === source.id && e.kind !== 'verify')
  if (!event)
    return ['CyberStrikeAI', '审计同步正常，暂无操作判定记录。', 'blue', '/audit']
  const stamp = new Date(event.occurred * 1000).toLocaleString('sv-SE')
  const decision = {approve:'要求人工审批',allow:'允许操作',deny:'拒绝操作'}[event.decision]
  const result = event.executed === 1 ? '已执行' : event.executed === 0 ? '未执行' : '执行结果未知'
  const ref = event.evidence ? event.evidence + ' ' : ''
  return ['CyberStrikeAI · 最近判定', stamp + '　' + ref + (decision || '未记录判定') + '，当时' + result + '。', 'blue', '/audit']
}
if (typeof module !== 'undefined') module.exports = governanceLine
