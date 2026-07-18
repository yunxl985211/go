/**
 * GOSM 日期格式化、数据校验工具。
 */

/**
 * formatDate 格式化时间戳为本地日期字符串。
 *
 * @param {number|Date} ts 时间戳（毫秒）或 Date 对象
 * @param {string} [fmt] 格式模板，默认 YYYY-MM-DD HH:mm:ss
 * @returns {string} 格式化后的日期字符串
 */
export function formatDate(ts, fmt = 'YYYY-MM-DD HH:mm:ss') {
  if (!ts) return '-'
  const date = ts instanceof Date ? ts : new Date(ts)
  if (isNaN(date.getTime())) return '-'

  const pad = (n) => String(n).padStart(2, '0')
  const map = {
    YYYY: date.getFullYear(),
    MM: pad(date.getMonth() + 1),
    DD: pad(date.getDate()),
    HH: pad(date.getHours()),
    mm: pad(date.getMinutes()),
    ss: pad(date.getSeconds())
  }
  return fmt.replace(/YYYY|MM|DD|HH|mm|ss/g, (m) => map[m])
}

/**
 * formatRelative 格式化为相对时间（如 "3 分钟前"）。
 *
 * @param {number} ts 时间戳（毫秒）
 * @returns {string} 相对时间描述
 */
export function formatRelative(ts) {
  if (!ts) return '-'
  const diff = Date.now() - ts
  if (diff < 0) return '未来'
  const seconds = Math.floor(diff / 1000)
  if (seconds < 60) return '刚刚'
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} 小时前`
  const days = Math.floor(hours / 24)
  if (days < 30) return `${days} 天前`
  return formatDate(ts, 'YYYY-MM-DD')
}

/**
 * isValidIP 校验 IPv4/IPv6 地址。
 *
 * @param {string} str 待校验字符串
 * @returns {boolean}
 */
export function isValidIP(str) {
  if (!str) return false
  // IPv4
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/
  if (ipv4.test(str)) {
    return str.split('.').every((p) => Number(p) >= 0 && Number(p) <= 255)
  }
  // IPv6 简单校验
  const ipv6 = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/
  return ipv6.test(str)
}

/**
 * isValidCIDR 校验 CIDR 网段。
 *
 * @param {string} str 待校验字符串
 * @returns {boolean}
 */
export function isValidCIDR(str) {
  if (!str) return false
  const parts = str.split('/')
  if (parts.length !== 2) return false
  return isValidIP(parts[0]) && Number(parts[1]) >= 0 && Number(parts[1]) <= 32
}

/**
 * isValidURL 校验 URL。
 *
 * @param {string} str 待校验字符串
 * @returns {boolean}
 */
export function isValidURL(str) {
  if (!str) return false
  try {
    const u = new URL(str)
    return u.protocol === 'http:' || u.protocol === 'https:'
  } catch (e) {
    return false
  }
}

/**
 * isValidDomain 校验域名。
 *
 * @param {string} str 待校验字符串
 * @returns {boolean}
 */
export function isValidDomain(str) {
  if (!str) return false
  return /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/.test(str)
}

/**
 * validateScanTarget 校验扫描目标（IP/CIDR/域名/URL）。
 *
 * @param {string} target 待校验目标
 * @returns {{valid: boolean, type: string}} 校验结果与目标类型
 */
export function validateScanTarget(target) {
  if (!target) return { valid: false, type: 'empty' }
  if (isValidURL(target)) return { valid: true, type: 'url' }
  if (isValidCIDR(target)) return { valid: true, type: 'cidr' }
  if (isValidIP(target)) return { valid: true, type: 'ip' }
  if (isValidDomain(target)) return { valid: true, type: 'domain' }
  return { valid: false, type: 'unknown' }
}
