/**
 * GOSM 文件导出工具。
 *
 * 支持将数据导出为 JSON/CSV/文本文件，以及触发二进制内容下载。
 */

/**
 * downloadBlob 触发 Blob 下载。
 *
 * @param {Blob} blob 文件 Blob 对象
 * @param {string} filename 文件名
 */
export function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  document.body.removeChild(link)
  setTimeout(() => URL.revokeObjectURL(url), 100)
}

/**
 * downloadText 下载文本内容。
 *
 * @param {string} content 文本内容
 * @param {string} filename 文件名
 * @param {string} [mime] MIME 类型，默认 text/plain
 */
export function downloadText(content, filename, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime })
  downloadBlob(blob, filename)
}

/**
 * downloadJSON 下载 JSON 文件。
 *
 * @param {object|Array} data 数据对象
 * @param {string} filename 文件名
 */
export function downloadJSON(data, filename) {
  const content = JSON.stringify(data, null, 2)
  downloadText(content, filename, 'application/json;charset=utf-8')
}

/**
 * downloadCSV 下载 CSV 文件。
 *
 * @param {Array<object>} rows 数据行
 * @param {string} filename 文件名
 * @param {Array<string>} [columns] 列定义，默认取首行键
 */
export function downloadCSV(rows, filename, columns) {
  if (!rows || !rows.length) {
    downloadText('', filename, 'text/csv;charset=utf-8')
    return
  }
  const cols = columns || Object.keys(rows[0])
  const escape = (val) => {
    const str = val == null ? '' : String(val)
    if (str.includes(',') || str.includes('"') || str.includes('\n')) {
      return `"${str.replace(/"/g, '""')}"`
    }
    return str
  }
  const header = cols.map(escape).join(',')
  const body = rows.map((row) => cols.map((c) => escape(row[c])).join(',')).join('\n')
  // 添加 BOM 以支持 Excel 正确识别 UTF-8
  const content = '\ufeff' + header + '\n' + body
  downloadText(content, filename, 'text/csv;charset=utf-8')
}

/**
 * downloadBase64 下载 base64 编码的二进制内容。
 *
 * @param {string} base64 base64 字符串
 * @param {string} filename 文件名
 * @param {string} mime MIME 类型
 */
export function downloadBase64(base64, filename, mime = 'application/octet-stream') {
  const binary = atob(base64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  const blob = new Blob([bytes], { type: mime })
  downloadBlob(blob, filename)
}

/**
 * copyToClipboard 复制文本到剪贴板。
 *
 * @param {string} text 文本内容
 * @returns {Promise<boolean>} 是否成功
 */
export async function copyToClipboard(text) {
  try {
    if (navigator.clipboard) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch (e) {
    // 回退方案
  }
  try {
    const textarea = document.createElement('textarea')
    textarea.value = text
    textarea.style.position = 'fixed'
    textarea.style.opacity = '0'
    document.body.appendChild(textarea)
    textarea.select()
    document.execCommand('copy')
    document.body.removeChild(textarea)
    return true
  } catch (e) {
    return false
  }
}
