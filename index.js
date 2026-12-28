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
    return {product:"Kore Project Doctor",version:"1.3.0",generatedAt:new Date().toISOString(),summary:{sourceFiles,findings:findings.length,severity,skippedLarge,skippedUnreadable},languages,findings};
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
    const launcher=el("button","kpd-launcher");
    launcher.type="button"; launcher.setAttribute("aria-label","Abrir Kore Project Doctor");
    launcher.append(el("span","kpd-launcher-mark","✳"),el("span","","Project Doctor"));
    const panel=el("section","kpd-panel"); panel.hidden=true; panel.setAttribute("aria-label","Kore Project Doctor");
    const header=el("header","kpd-header"),brand=el("div","kpd-brand");
    const logo=el("div","kpd-logo","✳"),brandCopy=el("div","kpd-brand-copy");
    brandCopy.append(el("strong","","Kore Project Doctor"),el("small","","PROJECT HEALTH · LOCAL ANALYSIS"));
    brand.append(logo,brandCopy);
    const headerRight=el("div","kpd-header-actions"),version=el("span","kpd-version","v1.3.0"),close=el("button","kpd-close","×");
    close.type="button";close.setAttribute("aria-label","Fechar painel");headerRight.append(version,close);header.append(brand,headerRight);
    const intro=el("div","kpd-intro");
    intro.append(el("span","kpd-eyebrow","INSPEÇÃO ESTÁTICA"),el("h2","kpd-heading","Entenda a saúde do seu projeto."),el("p","kpd-subheading","Encontre sinais de risco, qualidade e manutenção. A análise é local e não modifica seus arquivos."));
    const projectLabel=el("div","kpd-section-heading");
    projectLabel.append(el("span","","01 / PROJETO"),el("small","","Selecione uma pasta para começar"));
    const picker=el("input","kpd-native-picker");picker.type="file";picker.multiple=true;picker.setAttribute("webkitdirectory","");picker.setAttribute("directory","");picker.setAttribute("aria-label","Selecionar pasta do projeto");
    const drop=el("button","kpd-dropzone");drop.type="button";drop.setAttribute("aria-label","Escolher pasta do projeto");
    const dropIcon=el("span","kpd-drop-icon","↥"),dropCopy=el("span","kpd-drop-copy");
    dropCopy.append(el("strong","","Escolher pasta do projeto"),el("small","","Selecione uma pasta · até 5.000 arquivos e 100 MB"));
    const dropMeta=el("span","kpd-drop-meta","Nenhuma pasta selecionada");
    drop.append(dropIcon,dropCopy,dropMeta);
    const controls=el("div","kpd-controls");
    const scan=el("button","kpd-primary","Analisar projeto");scan.type="button";scan.disabled=true;
    const exportJson=el("button","kpd-secondary","JSON ↓");exportJson.type="button";exportJson.disabled=true;exportJson.setAttribute("aria-label","Exportar relatório JSON");
    const exportMd=el("button","kpd-secondary","Markdown ↓");exportMd.type="button";exportMd.disabled=true;exportMd.setAttribute("aria-label","Exportar relatório Markdown");
    controls.append(scan,exportJson,exportMd);
    const status=el("div","kpd-status");status.setAttribute("role","status");status.append(el("span","kpd-status-dot"),el("span","","Aguardando seleção de projeto."));
    const summaryHeading=el("div","kpd-section-heading kpd-summary-heading");
    summaryHeading.append(el("span","","02 / RESUMO"),el("small","","Indicadores da última análise"));
    const summary=el("div","kpd-summary");
    const findingsHeading=el("div","kpd-section-heading kpd-findings-heading");
    const findingsTitle=el("span","","03 / ACHADOS");const findingsCount=el("small","","Aguardando análise");findingsHeading.append(findingsTitle,findingsCount);
    const findingsTools=el("div","kpd-findings-tools");
    const search=el("input","kpd-search");search.type="search";search.placeholder="Buscar achado ou arquivo…";search.setAttribute("aria-label","Buscar achados");
    const filters=el("div","kpd-filters");
    const results=el("div","kpd-results");
    const footer=el("footer","kpd-footer");footer.append(el("span","","◈  SOMENTE LEITURA"),el("span","","Sem execução · Sem rede · Sem alterações"));
    panel.append(header,intro,projectLabel,picker,drop,controls,status,summaryHeading,summary,findingsHeading,findingsTools,results,footer);
    root.append(launcher,panel);document.body.append(root);
    let selected=[],lastReport=null,activeFilter="all";
    const filterDefs=[["all","Todos"],["critical","Críticos"],["high","Altos"],["medium","Médios"],["low","Baixos"]];
    const filterButtons=new Map();
    for(const [key,label] of filterDefs){const b=el("button","kpd-filter",label);b.type="button";if(key==="all")b.classList.add("is-active");b.setAttribute("aria-pressed",key==="all"?"true":"false");b.addEventListener("click",()=>{activeFilter=key;for(const [k,node] of filterButtons){node.classList.toggle("is-active",k===key);node.setAttribute("aria-pressed",k===key?"true":"false");}renderFindings();});filters.append(b);filterButtons.set(key,b);}
    findingsTools.append(filters,search);
    function setStatus(message,kind="neutral"){status.className="kpd-status"+(kind==="success"?" is-success":kind==="error"?" is-error":kind==="busy"?" is-busy":"");status.replaceChildren(el("span","kpd-status-dot"),el("span","",message));}
    function renderFindings(){
      results.replaceChildren();
      if(!lastReport){findingsCount.textContent="Aguardando análise";return;}
      const term=search.value.trim().toLowerCase();
      const visible=lastReport.findings.filter(f=>(activeFilter==="all"||f.severity===activeFilter)&&(!term||(f.code+" "+f.title+" "+f.file+" "+f.message).toLowerCase().includes(term)));
      findingsCount.textContent=visible.length+" de "+lastReport.findings.length+" achados";
      if(!visible.length){const empty=el("div","kpd-empty");empty.append(el("span","kpd-empty-mark","✓"),el("strong","",lastReport.findings.length?"Nenhum resultado para esse filtro":"Tudo limpo nos padrões verificados"),el("p","",lastReport.findings.length?"Altere o filtro ou a busca para ver outros achados.":"Nenhum dos padrões monitorados foi identificado nesta análise."));results.append(empty);return;}
      for(const f of visible){
        const item=el("article","kpd-finding kpd-"+f.severity),top=el("div","kpd-finding-top");
        const identity=el("div","kpd-finding-identity");identity.append(el("span","kpd-code",f.code),el("strong","",f.title));
        top.append(identity,el("span","kpd-severity",({critical:"Crítico",high:"Alto",medium:"Médio",low:"Baixo"})[f.severity]||f.severity));
        const location=el("div","kpd-location");location.append(el("code","kpd-path",f.file),el("span","kpd-line",f.line?"LINHA "+f.line:"PROJETO"));
        item.append(top,location,el("p","kpd-finding-message",f.message));results.append(item);
      }
    }
    function renderSummary(){
      summary.replaceChildren();
      const s=lastReport.summary,stats=[
        ["Arquivos de código",s.sourceFiles,"files"],
        ["Achados",s.findings,"findings"],
        ["Críticos + altos",s.severity.critical+s.severity.high,"risk"],
        ["Médios + baixos",s.severity.medium+s.severity.low,"other"]
      ];
      for(const [label,value,type] of stats){const card=el("div","kpd-stat kpd-stat-"+type);card.append(el("span","kpd-stat-label",label),el("strong","",String(value)));if(type==="risk")card.append(el("small","",value?"Requer revisão prioritária":"Nenhum risco alto encontrado"));summary.append(card);}
    }
    launcher.addEventListener("click",()=>{panel.hidden=!panel.hidden;});
    close.addEventListener("click",()=>{panel.hidden=true;});
    drop.addEventListener("click",()=>picker.click());
    picker.addEventListener("change",()=>{
      selected=Array.from(picker.files||[]);lastReport=null;scan.disabled=selected.length===0;exportJson.disabled=exportMd.disabled=true;
      summary.replaceChildren();results.replaceChildren();search.value="";activeFilter="all";
      for(const [key,node] of filterButtons){node.classList.toggle("is-active",key==="all");node.setAttribute("aria-pressed",key==="all"?"true":"false");}
      const folder=selected.length?pathOf(selected[0]).split("/")[0]:"";
      drop.classList.toggle("has-files",selected.length>0);
      dropMeta.textContent=selected.length?selected.length+" arquivos · "+folder:"Nenhuma pasta selecionada";
      setStatus(selected.length?"Pasta pronta. A análise só começa quando você clicar.":"Aguardando seleção de projeto.");
      findingsCount.textContent="Aguardando análise";
    });
    search.addEventListener("input",renderFindings);
    function download(name,content,type){
      const blob=new Blob([content],{type}),url=URL.createObjectURL(blob),a=el("a");a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
    }
    scan.addEventListener("click",async()=>{
      scan.disabled=true;scan.textContent="Analisando…";setStatus("Lendo e verificando arquivos selecionados…","busy");
      try{
        if(selected.length>MAX_FILES)throw new Error("Limite de 5.000 arquivos por análise excedido.");
        const prepared=[];let bytes=0;
        for(const file of selected){
          const path=pathOf(file),dot=path.lastIndexOf("."),ext=dot>=0?path.slice(dot).toLowerCase():"";
          if(!path||ignored(path)||!SOURCE_EXT.has(ext)||file.size>MAX_FILE_BYTES)continue;
          bytes+=file.size||0;if(bytes>MAX_TOTAL_BYTES)throw new Error("Limite de 100 MB de leitura por análise excedido.");
          prepared.push({name:file.name,webkitRelativePath:file.webkitRelativePath,size:file.size,__kpdText:await file.text()});
        }
        lastReport=scanFiles(prepared);renderSummary();renderFindings();
        setStatus("Análise concluída · "+lastReport.summary.findings+" achados para revisão.","success");
        exportJson.disabled=exportMd.disabled=false;
      }catch(error){lastReport=null;setStatus("Não foi possível concluir: "+(error&&error.message?error.message:"erro inesperado"),"error");}
      finally{scan.disabled=selected.length===0;scan.textContent="Analisar novamente";}
    });
    exportJson.addEventListener("click",()=>{if(lastReport)download("kore-project-doctor-report.json",JSON.stringify(lastReport,null,2),"application/json");});
    exportMd.addEventListener("click",()=>{if(lastReport)download("kore-project-doctor-report.md",markdownReport(lastReport),"text/markdown;charset=utf-8");});
    document.addEventListener("keydown",event=>{if(event.key==="Escape"&&!panel.hidden)panel.hidden=true;});
  }
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init,{once:true});else init();
})();
