/* Kore Project Doctor — offline, read-only UI plugin.
 * The installer loads kore.json, index.js and style.css.
 * No network, storage, project execution or automatic file access.
 */
(() => {
  "use strict";
  const SKIP_DIRS = new Set([".git",".hg",".svn",".venv","venv","env","node_modules","__pycache__",".pytest_cache",".mypy_cache",".ruff_cache","dist","build","target","vendor",".next",".nuxt","coverage"]);
  const SOURCE_EXT = new Set([".py",".js",".jsx",".mjs",".cjs",".ts",".tsx",".java",".kt",".kts",".go",".rs",".cs",".php",".rb",".swift",".c",".h",".cpp",".hpp",".html",".css",".scss",".sh",".ps1",".sql"]);
  const MAX_FILE_BYTES = 1000000, MAX_FILES = 5000, MAX_TOTAL_BYTES = 100000000;
  const RULES = [
    ["SEC001","critical","Possível segredo hardcoded",/(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*['"][^'"]{8,}['"]/i],
    ["SEC002","high","Uso de eval()",/\beval\s*\(/],
    ["SEC003","high","Execução de comando potencialmente insegura",/(?:shell\s*=\s*true|os\.system\s*\()/i],
    ["SEC004","medium","Possível SQL montado por concatenação",/(?:execute|executemany)\s*\([^)]*(?:\+\s*[A-Za-z_]|\bf['"])/i],
    ["BUG001","low","Marcador TODO/FIXME/HACK",/\b(?:TODO|FIXME|HACK|XXX)\b/],
    ["BUG002","medium","Tratamento de exceção excessivamente amplo",/\bexcept\s+(?:Exception|BaseException)\s*:/]
  ];
  const ORDER = {critical:0,high:1,medium:2,low:3};
  const pathOf = f => String(f.webkitRelativePath || f.name || "").replace(/\\/g,"/");
  const ignored = path => path.split("/").some(part => SKIP_DIRS.has(part));

  function scanFiles(inputFiles) {
    const files = Array.from(inputFiles || []);
    if (files.length > MAX_FILES) throw new Error("Limite de 5.000 arquivos por análise excedido.");
    const findings = [], languages = Object.create(null), rootNames = new Set();
    let sourceFiles = 0, skippedLarge = 0, skippedUnreadable = 0;
    for (const file of files) {
      const path = pathOf(file);
      if (!path || ignored(path)) continue;
      const segments = path.split("/");
      if (segments.length <= 2) rootNames.add(segments[segments.length - 1].toLowerCase());
      const dot = path.lastIndexOf("."), ext = dot >= 0 ? path.slice(dot).toLowerCase() : "";
      if (!SOURCE_EXT.has(ext)) continue;
      sourceFiles++;
      languages[ext.slice(1)] = (languages[ext.slice(1)] || 0) + 1;
      if (file.size > MAX_FILE_BYTES) skippedLarge++;
    }
    const relevant = files.filter(file => {
      const path = pathOf(file), dot = path.lastIndexOf(".");
      const ext = dot >= 0 ? path.slice(dot).toLowerCase() : "";
      return path && !ignored(path) && SOURCE_EXT.has(ext) && file.size <= MAX_FILE_BYTES;
    });
    let totalBytes = 0;
    for (const file of relevant) {
      totalBytes += file.size || 0;
      if (totalBytes > MAX_TOTAL_BYTES) throw new Error("Limite de 100 MB de leitura por análise excedido.");
      const content = file.__kpdText;
      if (typeof content !== "string") { skippedUnreadable++; continue; }
      const path = pathOf(file), lines = content.split(/\r?\n/);
      lines.forEach((line,index) => {
        for (const [code,severity,title,pattern] of RULES) {
          if (pattern.test(line)) findings.push({code,severity,title,file:path,line:index+1,message:"Padrão suspeito encontrado. Revise o contexto; isto não confirma uma vulnerabilidade."});
        }
      });
      if (lines.length > 1000) findings.push({code:"QLT001",severity:"low",title:"Arquivo muito extenso",file:path,line:null,message:"Arquivo com "+lines.length+" linhas; avalie dividi-lo em módulos."});
    }
    if (!rootNames.has("readme.md") && !rootNames.has("readme") && !rootNames.has("readme.txt"))
      findings.push({code:"STR001",severity:"low",title:"README não encontrado",file:"README.md",line:null,message:"Adicione documentação inicial com propósito, instalação e uso."});
    if (!rootNames.has(".gitignore"))
      findings.push({code:"STR002",severity:"low",title:".gitignore não encontrado",file:".gitignore",line:null,message:"Considere ignorar ambientes virtuais, dependências e builds."});
    findings.sort((a,b)=>(ORDER[a.severity]-ORDER[b.severity]) || a.file.localeCompare(b.file) || ((a.line||0)-(b.line||0)));
    const severity = {critical:0,high:0,medium:0,low:0};
    findings.forEach(item => severity[item.severity]++);
    return {product:"Kore Project Doctor",version:"1.1.0",generatedAt:new Date().toISOString(),summary:{sourceFiles,findings:findings.length,severity,skippedLarge,skippedUnreadable},languages,findings};
  }

  function markdownReport(report) {
    const out=["# Kore Project Doctor","","Análise estática local — os achados são heurísticos e exigem revisão humana.","","## Resumo","",
      "- Arquivos de código: "+report.summary.sourceFiles,
      "- Achados: "+report.summary.findings,
      "- Críticos: "+report.summary.severity.critical,
      "- Altos: "+report.summary.severity.high,
      "- Médios: "+report.summary.severity.medium,
      "- Baixos: "+report.summary.severity.low,
      "- Arquivos grandes ignorados: "+report.summary.skippedLarge,
      "- Arquivos não lidos: "+report.summary.skippedUnreadable,"","## Achados",""];
    if (!report.findings.length) out.push("Nenhum padrão coberto foi encontrado.");
    for (const f of report.findings) out.push("### ["+f.severity.toUpperCase()+"] "+f.code+" — "+f.title,"","- Arquivo: "+f.file+(f.line?", linha "+f.line:""),"- "+f.message,"");
    out.push("> Esta ferramenta não substitui testes, linters, SAST especializado ou revisão profissional.");
    return out.join("\n");
  }
  globalThis.KoreProjectDoctorCore = Object.freeze({scanFiles,markdownReport});
  if (typeof document === "undefined" || document.getElementById("kpd-root")) return;
  const el=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;};

  function init() {
    if (!document.body || document.getElementById("kpd-root")) return;
    const root=el("div"); root.id="kpd-root"; root.className="kpd-root";
    const launcher=el("button","kpd-launcher","Project Doctor"); launcher.type="button"; launcher.setAttribute("aria-label","Abrir Kore Project Doctor");
    const panel=el("section","kpd-panel"); panel.hidden=true; panel.setAttribute("aria-label","Kore Project Doctor");
    const header=el("header","kpd-header"), wrap=el("div"), close=el("button","kpd-close","×");
    wrap.append(el("strong","","Kore Project Doctor"),el("small","","Diagnóstico local e somente leitura"));
    close.type="button"; close.setAttribute("aria-label","Fechar"); header.append(wrap,close);
    const intro=el("p","kpd-intro","Análise estática local para identificar riscos, problemas de qualidade e sinais de manutenção. Seus arquivos permanecem no computador.");
    const controlsLabel=el("div","kpd-section-label","PROJETO");
    const controls=el("div","kpd-controls"), picker=el("input","kpd-picker");
    picker.type="file"; picker.multiple=true; picker.setAttribute("webkitdirectory",""); picker.setAttribute("directory",""); picker.setAttribute("aria-label","Selecionar pasta do projeto");
    const scan=el("button","kpd-primary","Analisar projeto"); scan.type="button"; scan.disabled=true;
    const exportJson=el("button","kpd-secondary","Exportar JSON"); exportJson.type="button"; exportJson.disabled=true;
    const exportMd=el("button","kpd-secondary","Exportar Markdown"); exportMd.type="button"; exportMd.disabled=true;
    controls.append(picker,scan,exportJson,exportMd);
    const status=el("p","kpd-status","Nenhuma pasta selecionada."), summaryLabel=el("div","kpd-section-label","RESUMO"), summary=el("div","kpd-summary"), resultsLabel=el("div","kpd-section-label","ACHADOS"), results=el("div","kpd-results");
    const footer=el("footer","kpd-footer","Somente leitura · Sem execução de código · Sem envio de dados · Sem alterações no projeto.");
    panel.append(header,intro,controlsLabel,controls,status,summaryLabel,summary,resultsLabel,results,footer); root.append(launcher,panel); document.body.append(root);
    let selected=[], lastReport=null;
    launcher.addEventListener("click",()=>{panel.hidden=!panel.hidden;});
    close.addEventListener("click",()=>{panel.hidden=true;});
    picker.addEventListener("change",()=>{
      selected=Array.from(picker.files||[]); lastReport=null; scan.disabled=selected.length===0;
      exportJson.disabled=exportMd.disabled=true; summary.replaceChildren(); results.replaceChildren(); resultsLabel.textContent="ACHADOS";
      const folder=selected.length?pathOf(selected[0]).split("/")[0]:"";
      status.textContent=selected.length?folder+" · "+selected.length+" arquivos selecionados. A análise só começa quando você clicar.":"Nenhuma pasta selecionada.";
    });
    function download(name,content,type) {
      const blob=new Blob([content],{type}),url=URL.createObjectURL(blob),a=el("a");
      a.href=url;a.download=name;a.click();URL.revokeObjectURL(url);
    }
    scan.addEventListener("click",async()=>{
      scan.disabled=true; status.textContent="Lendo arquivos selecionados…";
      try {
        if (selected.length>MAX_FILES) throw new Error("Limite de 5.000 arquivos por análise excedido.");
        const prepared=[]; let bytes=0;
        for (const file of selected) {
          const path=pathOf(file),dot=path.lastIndexOf("."),ext=dot>=0?path.slice(dot).toLowerCase():"";
          if (!path||ignored(path)||!SOURCE_EXT.has(ext)||file.size>MAX_FILE_BYTES) continue;
          bytes+=file.size||0;if(bytes>MAX_TOTAL_BYTES)throw new Error("Limite de 100 MB de leitura por análise excedido.");
          prepared.push({name:file.name,webkitRelativePath:file.webkitRelativePath,size:file.size,__kpdText:await file.text()});
        }
        lastReport=scanFiles(prepared); summary.replaceChildren(); results.replaceChildren();
        for (const [label,value] of [["Arquivos de código",lastReport.summary.sourceFiles],["Achados",lastReport.summary.findings],["Críticos / altos",lastReport.summary.severity.critical+lastReport.summary.severity.high],["Médios / baixos",lastReport.summary.severity.medium+lastReport.summary.severity.low]]) {
          const card=el("div","kpd-stat");card.append(el("strong","",String(value)),el("span","",label));summary.append(card);
        }
        resultsLabel.textContent="ACHADOS · "+lastReport.summary.findings;
        if (!lastReport.findings.length) results.append(el("p","kpd-empty","Nenhum padrão coberto foi encontrado. Nenhum dos padrões monitorados foi identificado."));
        for (const f of lastReport.findings) {
          const item=el("article","kpd-finding kpd-"+f.severity),top=el("div","kpd-finding-top");
          top.append(el("strong","",f.code+" · "+f.title),el("span","kpd-severity",f.severity));
          item.append(top,el("code","kpd-path",f.file+(f.line?":"+f.line:"")),el("p","",f.message));results.append(item);
        }
        status.textContent="Análise concluída. Revise o contexto de cada achado.";
        exportJson.disabled=exportMd.disabled=false;
      } catch(error) {
        status.textContent="Não foi possível concluir: "+(error&&error.message?error.message:"erro inesperado");
      } finally { scan.disabled=selected.length===0; }
    });
    exportJson.addEventListener("click",()=>{if(lastReport)download("kore-project-doctor-report.json",JSON.stringify(lastReport,null,2),"application/json");});
    exportMd.addEventListener("click",()=>{if(lastReport)download("kore-project-doctor-report.md",markdownReport(lastReport),"text/markdown;charset=utf-8");});
    document.addEventListener("keydown",event=>{if(event.key==="Escape"&&!panel.hidden)panel.hidden=true;});
  }
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init,{once:true});else init();
})();
