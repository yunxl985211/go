import{u as A,o as I,b as g,c as x,d as l,f as e,w as a,g as o,x as G,y as P,D as q,E as w,i as p,z as H,v as _,j as K,t as u,e as k,F as Q,G as W}from"./index-CVEfqCQW.js";import{f as b,a as h}from"./format-HxPBlPvK.js";import{S as X}from"./StateTag-aHkxguT8.js";import"./_plugin-vue_export-helper-DlAUqK2U.js";const Y={class:"panel"},Z={class:"panel-title"},tt={class:"text-mono"},et={class:"panel",style:{"margin-bottom":"12px"}},st={class:"panel-title"},lt={class:"panel",style:{"margin-bottom":"12px"}},at={class:"panel-title"},nt={class:"risk-legend"},ot={class:"risk-critical"},it={class:"risk-high"},dt={class:"risk-medium"},rt={class:"risk-low"},ut={class:"risk-info"},ct={class:"flex gap-12 mb-16"},pt={class:"panel"},mt={class:"panel-title"},ft={key:1,class:"empty-tip"},yt={__name:"Reports",setup(_t){A();const D=_([]),y=_(!1),$=_(!1),C=_(null),S=_(!1),i=_(null),V=K(()=>D.value.filter(s=>["completed","terminated","failed"].includes(s.state)));async function z(){y.value=!0;try{const s=await q();D.value=s.tasks||[]}catch(s){w.error(s.message||"任务列表加载失败")}finally{y.value=!1}}async function F(s){$.value=!0,C.value=s,S.value=!0;try{const t=await W(s.id),n=t.results||[],d=t.stats||{},r={critical:d.critical||0,high:d.high||0,medium:d.medium||0,low:d.low||0,info:d.info||0},m={};n.forEach(v=>{m[v.type]=(m[v.type]||0)+1}),i.value={task:s,results:n,riskStats:r,typeStats:m,total:n.length,generatedAt:new Date().toISOString()}}catch(t){w.error(t.message||"报告生成失败")}finally{$.value=!1}}function R(){if(!i.value)return;const s=i.value;let t=`# Gosm 扫描报告

`;t+=`- 任务名称：${s.task.name}
`,t+=`- 任务类型：${s.task.kind}
`,t+=`- 任务状态：${s.task.state}
`,t+=`- 创建时间：${b(s.task.created_at)}
`,t+=`- 耗时：${h(s.task.duration)}
`,t+=`- 报告生成：${b(s.generatedAt)}

`,t+=`## 风险统计

`,t+=`| 等级 | 数量 |
| --- | --- |
`,t+=`| 严重 | ${s.riskStats.critical} |
`,t+=`| 高危 | ${s.riskStats.high} |
`,t+=`| 中危 | ${s.riskStats.medium} |
`,t+=`| 低危 | ${s.riskStats.low} |
`,t+=`| 信息 | ${s.riskStats.info} |

`,t+=`## 类型统计

`,Object.entries(s.typeStats).forEach(([n,d])=>{t+=`- ${n}：${d}
`}),t+=`
## 结果明细

`,s.results.slice(0,100).forEach((n,d)=>{t+=`### ${d+1}. ${n.name||"-"} [${n.risk||"info"}]
`,t+=`- 目标：${n.target||"-"}${n.port?":"+n.port:""}
`,t+=`- 类型：${n.type||"-"}
`,n.cve&&(t+=`- CVE：${n.cve}
`),n.evidence&&(t+=`- 证据：
\`\`\`
${n.evidence}
\`\`\`
`),n.solution&&(t+=`- 修复建议：${n.solution}
`),t+=`
`}),O(`${s.task.name}-报告.md`,t,"text/markdown"),w.success("报告已导出")}function T(){if(!i.value)return;const s=JSON.stringify(i.value,null,2);O(`${i.value.task.name}-报告.json`,s,"application/json"),w.success("JSON 已导出")}function O(s,t,n){const d=new Blob([t],{type:n+";charset=utf-8"}),r=URL.createObjectURL(d),m=document.createElement("a");m.href=r,m.download=s,m.click(),URL.revokeObjectURL(r)}return I(z),(s,t)=>{var N;const n=p("Files"),d=p("el-icon"),r=p("el-table-column"),m=p("el-button"),v=p("el-table"),j=p("InfoFilled"),f=p("el-descriptions-item"),L=p("el-descriptions"),B=p("PieChart"),E=p("Download"),J=p("List"),M=p("el-drawer"),U=H("loading");return g(),x("div",null,[l("div",Y,[l("div",Z,[e(d,null,{default:a(()=>[e(n)]),_:1}),t[1]||(t[1]=o("报告管理 ",-1))]),t[3]||(t[3]=l("p",{class:"text-secondary",style:{margin:"0 0 12px","font-size":"13px"}}," 基于扫描任务与结果生成报告，支持导出为 Markdown / JSON 格式。 ",-1)),G((g(),P(v,{data:V.value,size:"small","empty-text":"暂无已完成任务"},{default:a(()=>[e(r,{label:"任务名称","min-width":"160"},{default:a(({row:c})=>[l("span",tt,u(c.name),1)]),_:1}),e(r,{label:"类型",width:"100",prop:"kind"}),e(r,{label:"状态",width:"110"},{default:a(({row:c})=>[e(X,{state:c.state},null,8,["state"])]),_:1}),e(r,{label:"结果数",width:"90"},{default:a(({row:c})=>[o(u(c.result_count||0),1)]),_:1}),e(r,{label:"创建时间",width:"160"},{default:a(({row:c})=>[o(u(k(b)(c.created_at)),1)]),_:1}),e(r,{label:"耗时",width:"100"},{default:a(({row:c})=>[o(u(k(h)(c.duration)),1)]),_:1}),e(r,{label:"操作",width:"140",fixed:"right"},{default:a(({row:c})=>[e(m,{text:"",type:"primary",size:"small",loading:$.value,onClick:vt=>F(c)},{default:a(()=>[...t[2]||(t[2]=[o("生成报告",-1)])]),_:1},8,["loading","onClick"])]),_:1})]),_:1},8,["data"])),[[U,y.value]])]),e(M,{modelValue:S.value,"onUpdate:modelValue":t[0]||(t[0]=c=>S.value=c),title:`扫描报告 - ${((N=C.value)==null?void 0:N.name)||""}`,size:"640px",direction:"rtl"},{default:a(()=>[i.value?(g(),x(Q,{key:0},[l("div",et,[l("div",st,[e(d,null,{default:a(()=>[e(j)]),_:1}),t[4]||(t[4]=o("任务信息",-1))]),e(L,{column:1,border:"",size:"small"},{default:a(()=>[e(f,{label:"任务名称"},{default:a(()=>[o(u(i.value.task.name),1)]),_:1}),e(f,{label:"任务类型"},{default:a(()=>[o(u(i.value.task.kind),1)]),_:1}),e(f,{label:"任务状态"},{default:a(()=>[o(u(i.value.task.state),1)]),_:1}),e(f,{label:"创建时间"},{default:a(()=>[o(u(k(b)(i.value.task.created_at)),1)]),_:1}),e(f,{label:"耗时"},{default:a(()=>[o(u(k(h)(i.value.task.duration)),1)]),_:1}),e(f,{label:"结果总数"},{default:a(()=>[o(u(i.value.total),1)]),_:1}),e(f,{label:"生成时间"},{default:a(()=>[o(u(k(b)(i.value.generatedAt)),1)]),_:1})]),_:1})]),l("div",lt,[l("div",at,[e(d,null,{default:a(()=>[e(B)]),_:1}),t[5]||(t[5]=o("风险统计",-1))]),l("div",nt,[l("span",null,[t[6]||(t[6]=l("span",{class:"dot bg-critical"},null,-1)),t[7]||(t[7]=o("严重：",-1)),l("b",ot,u(i.value.riskStats.critical),1)]),l("span",null,[t[8]||(t[8]=l("span",{class:"dot bg-high"},null,-1)),t[9]||(t[9]=o("高危：",-1)),l("b",it,u(i.value.riskStats.high),1)]),l("span",null,[t[10]||(t[10]=l("span",{class:"dot bg-medium"},null,-1)),t[11]||(t[11]=o("中危：",-1)),l("b",dt,u(i.value.riskStats.medium),1)]),l("span",null,[t[12]||(t[12]=l("span",{class:"dot bg-low"},null,-1)),t[13]||(t[13]=o("低危：",-1)),l("b",rt,u(i.value.riskStats.low),1)]),l("span",null,[t[14]||(t[14]=l("span",{class:"dot bg-info"},null,-1)),t[15]||(t[15]=o("信息：",-1)),l("b",ut,u(i.value.riskStats.info),1)])])]),l("div",ct,[e(m,{type:"primary",onClick:R},{default:a(()=>[e(d,null,{default:a(()=>[e(E)]),_:1}),t[16]||(t[16]=o("导出 Markdown ",-1))]),_:1}),e(m,{onClick:T},{default:a(()=>[e(d,null,{default:a(()=>[e(E)]),_:1}),t[17]||(t[17]=o("导出 JSON ",-1))]),_:1})]),l("div",pt,[l("div",mt,[e(d,null,{default:a(()=>[e(J)]),_:1}),t[18]||(t[18]=o("结果概览（前 20 条）",-1))]),e(v,{data:i.value.results.slice(0,20),size:"small"},{default:a(()=>[e(r,{label:"名称","min-width":"160",prop:"name"}),e(r,{label:"风险",width:"80",prop:"risk"}),e(r,{label:"目标","min-width":"140",prop:"target"}),e(r,{label:"类型",width:"90",prop:"type"})]),_:1},8,["data"])])],64)):(g(),x("div",ft,"正在生成报告…"))]),_:1},8,["modelValue","title"])])}}};export{yt as default};
