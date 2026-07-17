// 日期/时长/枚举格式化工具

/**
 * 日期时间格式化：ISO 字符串或时间戳 → YYYY-MM-DD HH:mm:ss
 */
export function formatDateTime(input) {
  if (!input) return '-'
  let d
  if (input instanceof Date) {
    d = input
  } else if (typeof input === 'number') {
    d = new Date(input)
  } else if (typeof input === 'string') {
    // Go 的 RFC3339 形如 2024-01-02T15:04:05Z 或带时区
    d = new Date(input)
  } else {
    return String(input)
  }
  if (isNaN(d.getTime())) return String(input)
  const pad = n => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

/**
 * 时长格式化：秒数或 Go Duration 字符串 → 可读形式
 */
export function formatDuration(input) {
  if (!input) return '-'
  if (typeof input === 'string') {
    // Go Duration.String() 形如 "1m23.5s" / "500ms" / "2h3m0.5s"
    return humanizeGoDuration(input)
  }
  const sec = Number(input)
  if (isNaN(sec)) return String(input)
  return formatSeconds(sec)
}

function formatSeconds(sec) {
  if (sec < 1) return `${Math.round(sec * 1000)}ms`
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = Math.floor(sec % 60)
  if (h > 0) return `${h}h ${m}m ${s}s`
  if (m > 0) return `${m}m ${s}s`
  return `${s}s`
}

// 解析 Go Duration 字符串为可读形式
function humanizeGoDuration(str) {
  const re = /(\d+(\.\d+)?)(ns|us|µs|ms|s|m|h)/g
  const units = { ns: 'ns', us: 'µs', 'µs': 'µs', ms: 'ms', s: 's', m: 'm', h: 'h' }
  let match
  let out = ''
  let hasH = false, hasM = false
  while ((match = re.exec(str)) !== null) {
    const val = parseFloat(match[1])
    const unit = match[3]
    if (unit === 'h') { out += `${Math.floor(val)}h `; hasH = true }
    else if (unit === 'm') { out += `${Math.floor(val)}m `; hasM = true }
    else if (unit === 's') { out += `${Math.round(val * 10) / 10}s ` }
    else if (unit === 'ms') { out += `${Math.round(val)}ms ` }
    else { out += `${val}${units[unit] || unit} ` }
  }
  return out.trim() || str
}

/**
 * 风险等级 → 中文
 */
export function riskText(risk) {
  return ({ critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息' })[risk] || risk || '-'
}

/**
 * 任务状态 → 中文
 */
export function stateText(state) {
  return ({
    pending: '等待中',
    running: '运行中',
    paused: '已暂停',
    completed: '已完成',
    terminated: '已终止',
    failed: '失败'
  })[state] || state || '-'
}

/**
 * 结果类型 → 中文
 */
export function typeText(type) {
  return ({
    vuln: '漏洞',
    asset: '资产',
    port: '端口',
    service: '服务',
    sensitive: '敏感信息',
    compliance: '合规'
  })[type] || type || '-'
}

/**
 * 百分比格式化
 */
export function formatPercent(p) {
  if (p == null || isNaN(p)) return '0%'
  return `${Math.round(p)}%`
}

/**
 * 截断长文本
 */
export function truncate(str, len = 60) {
  if (!str) return ''
  return str.length > len ? str.slice(0, len) + '…' : str
}
