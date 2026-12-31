/* Kore Project Doctor — agente fluente (sem painel fixo na tela).
 * O instalador carrega kore.json, index.js e style.css.
 * Sem rede, sem execução de código do projeto, sem gravação dentro do projeto.
 * Substitui a caixa enorme por um agente discreto: ícone flutuante pequeno,
 * popover compacto e execução em background.
 */
(() => {
  "use strict";

  // ============ CONSTANTES E REGRAS ============
  const SKIP_DIRS = new Set([".git",".hg",".svn",".venv","venv","env","node_modules","__pycache__",".pytest_cache",".mypy_cache",".ruff_cache","dist","build","target","vendor",".next",".nuxt","coverage","checkpoints"]);
  const SOURCE_EXT = new Set([".py",".js",".jsx",".mjs",".cjs",".ts",".tsx",".java",".kt",".kts",".go",".rs",".cs",".php",".rb",".swift",".c",".h",".cpp",".hpp",".html",".css",".scss",".sh",".ps1",".sql"]);
  const VERSION = "2.3.0";
  const MAX_FILE_BYTES = 1000000, MAX_FILES = 10000, MAX_TOTAL_BYTES = 100000000;
  const RULES = [
    ["SEC001","critical","Possível segredo hardcoded","HIGH",/(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*['"][^'"]{8,}['"]/i],
    ["SEC002","high","Uso de eval()","HIGH",/\beval\s*\(/],
    ["SEC003","high","Execução de comando potencialmente insegura","HIGH",/(?:shell\s*=\s*true|os\.system\s*\()/i],
    ["SEC004","medium","Possível SQL montado por concatenação","MEDIUM",/(?:execute|executemany)\s*\([^)]*(?:\+\s*[A-Za-z_]|\bf['"])/i],
    ["BUG001","low","Marcador TODO/FIXME/HACK","MEDIUM",/\b(?:TODO|FIXME|HACK|XXX)\b/],
    ["BUG002","medium","Tratamento de exceção excessivamente amplo","MEDIUM",/\b(?:except\s+(?:Exception|BaseException)\s*:|catch\s*\((?:Exception|Error)\s*\))/i],
    ["JAVA001","high","Execução de comando potencialmente insegura (Java)","MEDIUM",/\b(Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\(/i],
    ["GO001","high","Execução de comando potencialmente insegura (Go)","MEDIUM",/\bexec\.Command\s*\(/i],
    ["QLT001","low","Arquivo muito extenso","LOW",/.*/],
    ["QLT002","low","Import não utilizado","MEDIUM",/.*/],
    ["STR001","low","README não encontrado","CONFIRMED",/.*/],
    ["STR002","low",".gitignore não encontrado","CONFIRMED",/.*/],
    ["DEP001","medium","package.json inválido","CONFIRMED",/.*/],
    ["SEC005","high","Execução dinâmica com variável","MEDIUM",/(?!)/],
    ["SEC006","high","subprocess/child_process com shell=true","HIGH",/(?!)/],
    ["SEC007","high","Comando de shell montado dinamicamente","MEDIUM",/(?!)/],
    ["SEC008","high","SQL montado dinamicamente","HIGH",/(?!)/],
    ["SEC009","medium","Possível segredo por entropia","LOW",/(?!)/],
  ];
  const REMEDIATIONS = {
    SEC001:{title:"Remover segredo do código",advice:"Mova o valor para uma variável de ambiente ou cofre de segredos.",steps:["Identifique a credencial sem revelar seu valor.","Substitua por leitura de variável de ambiente.","Se houve commit, rode rotação/revogação."]},
    SEC002:{title:"Eliminar execução dinâmica insegura",advice:"Evite eval(). Use JSON.parse ou parser específico.",steps:["Substitua eval por parser restrito.","Valide esquema e tipos.","Adicione testes."]},
    SEC003:{title:"Executar comandos com argumentos seguros",advice:"Use lista de argumentos com shell desativado.",steps:["Use subprocess.run([...], shell=False) ou execFile.","Valide parâmetros com allowlist."]},
    SEC004:{title:"Usar consultas SQL parametrizadas",advice:"Separe SQL dos valores com placeholders do driver.",steps:["Converta para parâmetros vinculados.","Mantenha nomes de tabela em allowlist."]},
    SEC005:{title:"Evitar execução dinâmica com variável",advice:"Não passe variáveis para eval/exec/compile.",steps:["Substitua por JSON.parse ou parseador restrito."]},
    SEC006:{title:"Desativar shell em execução de comandos",advice:"Use shell:false e lista de argumentos.",steps:["Use execFile com array de argumentos."]},
    SEC007:{title:"Não montar comandos de shell por concatenação",advice:"Construa comandos com array de argumentos.",steps:["Substitua template strings por array de argumentos."]},
    SEC008:{title:"Usar consultas SQL parametrizadas",advice:"Nunca monte SQL com template literal ou concatenação.",steps:["Use parâmetros vinculados ($1, ?, :nome)."]},
    SEC009:{title:"Investigar possível segredo por entropia",advice:"Strings com alta entropia podem ser tokens hardcoded.",steps:["Mova para variável de ambiente ou secret manager."]},
    BUG001:{title:"Resolver ou documentar o TODO",advice:"Implemente, abra issue ou remova o marcador.",steps:["Leia o contexto e implemente ou registre issue."]},
    BUG002:{title:"Restringir tratamento de exceções",advice:"Capture apenas exceções esperadas.",steps:["Troque captura genérica por tipos específicos."]},
    JAVA001:{title:"Evitar execução insegura em Java",advice:"Use ProcessBuilder com lista de argumentos.",steps:["Substitua Runtime.exec por ProcessBuilder(List)."]},
    GO001:{title:"Evitar exec.Command com entrada do usuário em Go",advice:"Use exec.Command com slice de argumentos.",steps:["Defina shell=false e valide argumentos."]},
    QLT001:{title:"Dividir arquivo grande",advice:"Separe responsabilidades em módulos menores.",steps:["Divida o arquivo incremental por responsabilidade."]},
    QLT002:{title:"Remover import não utilizado",advice:"Remova imports não usados.",steps:["Remova o import desnecessário e rode o linter."]},
    STR001:{title:"Adicionar documentação inicial",advice:"Crie README com propósito, instalação e uso.",steps:["Documente instalação e exemplo mínimo de uso."]},
    STR002:{title:"Adicionar .gitignore adequado",advice:"Ignore artefatos gerados, caches e ambientes virtuais.",steps:["Adicione padrões de build e cache."]},
    DEP001:{title:"Corrigir package.json inválido",advice:"Corrija a sintaxe JSON preservando campos existentes.",steps:["Faça a menor correção possível e valide com parser JSON."]},
  };
  const ORDER = {critical:0,high:1,medium:2,low:3,info:4};
  const CONF_LABEL = {CONFIRMED:"Confirmado",HIGH:"Alta",MEDIUM:"Média",LOW:"Baixa"};
  const SEVERITY_LABEL = {critical:"Crítico",high:"Alto",medium:"Médio",low:"Baixo"};
  const PENALTIES = {critical:35,high:20,medium:10,low:5,info:2};

  // ============ FUNÇÕES UTILITÁRIAS ============
  const pathOf = f => String(f.webkitRelativePath || f.name || "").replace(/\\/g,"/");
  const ignored = path => path.split("/").some(part => SKIP_DIRS.has(part));
  const PROJECT_MARKERS = new Map([
    ["package.json",3],["pyproject.toml",3],["cargo.toml",3],["go.mod",3],
    ["pom.xml",3],["build.gradle",3],["build.gradle.kts",3],["composer.json",3],
    ["gemfile",3],["mix.exs",3],["pubspec.yaml",3],["deno.json",3],["deno.jsonc",3],
    ["requirements.txt",2],["setup.py",2]
  ]);

  function detectProjectRoot(files) {
    const scores = new Map();
    let fallbackRoot = "";
    for (const file of files) {
      const path = pathOf(file);
      if (!path) continue;
      const parts = path.split("/");
      if (!fallbackRoot && parts.length > 1) fallbackRoot = parts[0];
      if (parts.length < 2) continue;
      const marker = parts[parts.length - 1].toLowerCase();
      const weight = PROJECT_MARKERS.get(marker) || 0;
      if (!weight) continue;
      const directory = parts.slice(0,-1).join("/");
      scores.set(directory,(scores.get(directory)||0)+weight);
    }
    if (!scores.size) return fallbackRoot;
    return Array.from(scores.entries())
      .sort((a,b)=>b[1]-a[1] || a[0].split("/").length-b[0].split("/").length || a[0].localeCompare(b[0]))[0][0];
  }

  function isIntentionalRetryCatch(lines,index) {
    const before = lines.slice(Math.max(0,index-8),index).join("\n");
    const after = lines.slice(index+1,Math.min(lines.length,index+9)).join("\n");
    return /for\s+\w+\s+in\s+range\s*\(/.test(before)
      && /\braise\b/.test(after)
      && /\bsleep\s*\(/.test(after);
  }

  function computeScore(findings) {
    let score = 100;
    const deductions = {critical:0,high:0,medium:0,low:0,info:0};
    let hasCritical = false;
    for (const f of findings) {
      const sev = f.severity;
      const p = PENALTIES[sev];
      if (p === undefined) continue;
      deductions[sev] = (deductions[sev]||0) + p;
      score -= p;
      if (sev === "critical") hasCritical = true;
    }
    let cap = false;
    if (hasCritical && score > 69) { score = 69; cap = true; }
    let grade = "F";
    if (score >= 90) grade = "A";
    else if (score >= 80) grade = "B";
    else if (score >= 70) grade = "C";
    else if (score >= 60) grade = "D";
    return {score: Math.max(0, score), grade, deductions, criticalCapApplied: cap};
  }

  function buildAgentPrompt(finding, remediation) {
    const r = remediation || REMEDIATIONS[finding.code] || {title:"Investigar o achado",advice:"Inspecione o contexto antes de propor alterações.",steps:["Confirme se o achado é real.","Explique o risco e proponha a menor correção segura.","Adicione testes e valide a mudança."]};
    return [
      "## PERSONA",
      "engenheiro de software sênior neste projeto Kore, especialista em diagnóstico estático e correção segura.",
      "",
      "## OBJETIVO",
      "Corrigir o achado abaixo com a menor alteração possível, compatível com a arquitetura existente, sem efeitos colaterais.",
      "",
      "## CONTEXTO",
      "ACHADO: "+finding.code+" — "+finding.title,
      "GRAVIDADE: "+finding.severity,
      "CONFIANÇA: "+(CONF_LABEL[finding.confidence]||finding.confidence),
      "ARQUIVO: "+finding.file,
      "LINHA APROXIMADA: "+(finding.line || "não informada"),
      "DESCRIÇÃO DO SCANNER: "+finding.message,
      "ORIENTAÇÃO: "+r.advice,
      "",
      "## EXECUÇÃO",
      "PLANO SUGERIDO:",
      ...r.steps.map((step,index)=>(index+1)+". "+step),
      "",
      "## RESTRIÇÕES",
      "- Abra o arquivo e leia o contexto ao redor antes de editar; o achado é heurístico e pode ser falso positivo.",
      "- Não invente APIs, dependências, requisitos ou arquivos. Siga os padrões já usados no projeto.",
      "- Não faça refatorações não relacionadas nem altere comportamento público sem justificativa.",
      "- Não revele, copie para logs ou inclua em sua resposta valores de segredos ou credenciais.",
      "- Se a correção exigir decisão de produto, migração, remoção de dados ou ação destrutiva, explique e peça autorização antes.",
      "- Implemente a correção somente se o achado for confirmado; se for falso positivo, explique a evidência e não altere o código.",
      "- Crie ou atualize testes que reproduzam o problema e cubram a correção.",
      "- Execute os testes e verificações relevantes disponíveis no projeto. Não diga que passou se não executou.",
      "- Ao terminar, informe causa, arquivos alterados, solução aplicada, testes executados e limitações.",
      "",
      "## FORMATO",
      "Resposta em português. Comece pela inspeção do contexto. Depois apresente um plano curto e execute a correção segura.",
      "",
      "## REGRAS",
      "- Somente leitura até confirmar o achado.",
      "- Nenhuma alteração destrutiva sem autorização explícita.",
      "- Preserve a assinatura pública de funções e classes afetadas.",
      "",
      "## FALLBACK",
      "Se o contexto não sustentar a correção, relate o achado como falso positivo com a evidência coletada e não altere o código.",
      "",
      "## BUILD",
      "Use {{BUILD_COMMAND}} para compilar e {{TEST_COMMAND}} para testar após a correção. Substitua os placeholders pelos comandos reais do projeto.",
      ""
    ].join("\n");
  }

  function enrichFinding(finding) {
    const remediation=REMEDIATIONS[finding.code] || {title:"Investigar o achado",advice:"Confirme o contexto.",steps:[]};
    return {...finding,remediation:{title:remediation.title,advice:remediation.advice,steps:remediation.steps},agentPrompt:buildAgentPrompt(finding,remediation)};
  }

  function scanFiles(inputFiles) {
    const files = Array.from(inputFiles || []);
    if (files.length > MAX_FILES) throw new Error("Limite de 10.000 arquivos por análise excedido.");
    const findings = [], languages = Object.create(null), rootNames = new Set();
    const projectRoot = detectProjectRoot(files);
    let sourceFiles = 0, skippedLarge = 0, skippedUnreadable = 0;
    for (const file of files) {
      const path = pathOf(file);
      if (!path || ignored(path)) continue;
      const segments = path.split("/");
      if (segments.slice(0,-1).join("/") === projectRoot) rootNames.add(segments[segments.length - 1].toLowerCase());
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
      const path = pathOf(file), dot = path.lastIndexOf("."), ext = dot >= 0 ? path.slice(dot).toLowerCase() : "";
      const lines = content.split(/\r?\n/);
      lines.forEach((line,index) => {
        for (const [code,severity,title,confidence,pattern] of RULES) {
          if (code === "BUG002" && isIntentionalRetryCatch(lines,index)) continue;
          if (code === "QLT001") continue;
          if (code === "STR001" || code === "STR002") continue;
          if (code === "DEP001") continue;
          if (code === "QLT002" || code === "SEC005" || code === "SEC006" || code === "SEC007" || code === "SEC008" || code === "SEC009" || code === "JAVA001" || code === "GO001") continue;
          if (pattern.test(line)) {
            let message = "Padrão suspeito encontrado. Revise o contexto; isto não confirma uma vulnerabilidade.";
            if (code === "SEC001") {
              const m = line.match(/['"]([^'"]{8,})['"]/);
              if (m) {
                const secret = m[1];
                const masked = secret.length <= 10 ? "***" : secret.slice(0,4)+"…"+secret.slice(-4);
                message = "Valor mascarado: "+masked+". Revise o contexto; isto não confirma uma vulnerabilidade.";
              }
            }
            findings.push({code,severity,title,confidence,file:path,line:index+1,message});
          }
        }
      });

      // Análise JS/TS aprofundada
      if (ext === ".js" || ext === ".jsx" || ext === ".ts" || ext === ".tsx") {
        const jsFindings = analyzeJS(content, path);
        for (const jf of jsFindings) findings.push(jf);
      }

      if (lines.length > 1000) findings.push({code:"QLT001",severity:"low",title:"Arquivo muito extenso",confidence:"LOW",file:path,line:null,message:"Arquivo com "+lines.length+" linhas."});
    }
    if (!rootNames.has("readme.md") && !rootNames.has("readme") && !rootNames.has("readme.txt"))
      findings.push({code:"STR001",severity:"low",title:"README não encontrado",confidence:"CONFIRMED",file:"README.md",line:null,message:"Adicione documentação inicial."});
    if (!rootNames.has(".gitignore"))
      findings.push({code:"STR002",severity:"low",title:".gitignore não encontrado",confidence:"CONFIRMED",file:".gitignore",line:null,message:"Adicione .gitignore adequado."});
    for (let i=0;i<findings.length;i++) findings[i]=enrichFinding(findings[i]);
    findings.sort((a,b)=>(ORDER[a.severity]-ORDER[b.severity]) || a.file.localeCompare(b.file) || ((a.line||0)-(b.line||0)));
    const severity = {critical:0,high:0,medium:0,low:0,info:0};
    findings.forEach(item => severity[item.severity]++);
    const score = computeScore(findings);
    return {product:"Kore Project Doctor",version:VERSION,generatedAt:new Date().toISOString(),summary:{sourceFiles,findings:findings.length,severity,skippedLarge,skippedUnreadable,score},languages,findings};
  }

  function _entropy(text) {
    if (!text) return 0;
    const freq = {};
    for (const ch of text) freq[ch] = (freq[ch] || 0) + 1;
    const len = text.length;
    return -Object.values(freq).reduce((sum, count) => sum + (count / len) * Math.log2(count / len), 0);
  }

  function analyzeJS(content, filePath) {
    const findings = [];
    const lines = content.split(/\r?\n/);
    lines.forEach((line, i) => {
      if (/\beval\s*\(/.test(line) && !/eval\s*\(\s*['"]/.test(line)) {
        findings.push({code:"SEC005",severity:"high",title:"Execução dinâmica com variável",confidence:"MEDIUM",file:filePath,line:i+1,message:"eval recebe um valor não-literal."});
      }
      if (/(?:exec|execFile|spawn|execSync)\s*\(/.test(line) && /shell\s*:\s*true/i.test(line)) {
        findings.push({code:"SEC006",severity:"high",title:"child_process com shell:true",confidence:"HIGH",file:filePath,line:i+1,message:"shell:true permite injeção de comando."});
      }
      if (/\.execute\s*\(|db\.query\s*\(|\.query\s*\(/i.test(line)) {
        if (/`/.test(line) || /['"]\s*\+\s*[A-Za-z_]/.test(line) || /[A-Za-z_]\s*\+\s*['"]/.test(line)) {
          findings.push({code:"SEC008",severity:"high",title:"SQL montado dinamicamente",confidence:"MEDIUM",file:filePath,line:i+1,message:"SQL com template literal ou concatenação."});
        }
      }
    });
    const SECRET_MIN_LENGTH = 20;
    const ENTROPY_THRESHOLD = 4.5;
    lines.forEach((line, i) => {
      const m = line.match(/(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*['"]([^'"]{20,})['"]/i);
      if (m) {
        const secret = m[1];
        const ent = _entropy(secret);
        if (ent > ENTROPY_THRESHOLD && secret.length >= SECRET_MIN_LENGTH) {
          findings.push({code:"SEC009",severity:"medium",title:"Possível segredo por entropia",confidence:"MEDIUM",file:filePath,line:i+1,message:"String com alta entropia ("+ent.toFixed(1)+") pode ser segredo."});
        }
      }
    });
    return findings;
  }

  function markdownReport(report) {
    const out=["# Kore Project Doctor","","Análise estática local — achados heurísticos.","","## Resumo","",
      "- Arquivos de código: "+report.summary.sourceFiles,
      "- Achados: "+report.summary.findings,
      "- Críticos: "+report.summary.severity.critical,
      "- Altos: "+report.summary.severity.high,
      "- Médios: "+report.summary.severity.medium,
      "- Baixos: "+report.summary.severity.low];
    const s = report.summary.score;
    if (s) {
      out.push("- Pontuação: **"+s.score+" / 100**","- Grau: **"+s.grade+"**");
    }
    out.push("","## Achados","");
    if (!report.findings.length) out.push("Nenhum padrão encontrado.");
    for (const f of report.findings) {
      out.push("### ["+f.severity.toUpperCase()+"] "+f.code+" — "+f.title,"","- "+f.file+(f.line?", linha "+f.line:""),"- "+f.message,"");
    }
    return out.join("\n");
  }

  function sarifReport(report) {
    const runs = [{
      tool: { driver: { name: report.product, version: report.version, informationUri: "https://github.com/fatalitylabs/Kore-Project-Doctor", rules: [] } },
      results: report.findings.map(f => {
        const level = {critical:"error",high:"error",medium:"warning",low:"note",info:"note"}[f.severity] || "note";
        return { ruleId: f.code, level, message: {text: "["+f.confidence+"] "+f.message}, locations: [{ physicalLocation: { artifactLocation: {uri: f.file}, region: {startLine: f.line || 1, startColumn: 1} } } ], properties: {confidence: f.confidence, severity: f.severity, title: f.title} };
      }),
      properties: { project: "projeto", sourceFiles: report.summary.sourceFiles, findingsTotal: report.summary.findings, findingsBySeverity: report.summary.severity, generatedAt: report.generatedAt }
    }];
    const seen = new Set();
    runs[0].tool.driver.rules = report.findings.reduce((acc, f) => {
      if (seen.has(f.code)) return acc;
      seen.add(f.code);
      acc.push({id: f.code, name: f.code.toLowerCase(), shortDescription: {text: f.title}, fullDescription: {text: f.title + ". Achado heurístico."}, help: {text: "Revise o contexto antes de alterar."}, defaultConfiguration: {level: {critical:"error",high:"error",medium:"warning",low:"note",info:"note"}[f.severity] || "note"}});
      return acc;
    }, []);
    return {$schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-schema/2.1.0-rc.2/draft-schema/sarif-2.1.0-rc.2-2.json", version: "2.1.0", runs: [runs[0]]};
  }

  // ============ EXPORTA CORE PARA NODE / IA ============
  // Se não houver DOM (ex.: Node.js), expõe apenas o core e encerra aqui.
  globalThis.KoreProjectDoctorCore = Object.freeze({scanFiles, markdownReport, sarifReport, buildAgentPrompt, enrichFinding, detectProjectRoot, computeScore, VERSION});
  if (typeof document === "undefined") return;

  // ============ AGENTE FLUENTE (UI discreta) ============
  const el=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;};

  let selected=[], lastReport=null;

  function initAgent() {
    if (document.getElementById("kpd-agent-root")) return;
    const root = el("div","kpd-agent-root");
    root.id="kpd-agent-root";

    const trigger = el("button","kpd-agent-trigger");
    trigger.type="button"; trigger.setAttribute("aria-label","Abrir Project Doctor");
    trigger.innerHTML = '<span class="kpd-agent-icon">✳</span><span class="kpd-agent-label">Doctor</span>';
    trigger.title="Project Doctor — diagnóstico estático";

    const popover = el("div","kpd-agent-popover");
    popover.hidden = true;
    const header = el("div","kpd-agent-header");
    const title = el("div","kpd-agent-title","Project Doctor");
    const close = el("button","kpd-agent-close","×"); close.type="button";
    header.append(title, close);
    const body = el("div","kpd-agent-body");
    const status = el("div","kpd-agent-status","Pronto. Selecione uma pasta e clique em Analisar.");
    const actions = el("div","kpd-agent-actions");
    const pickBtn = el("button","kpd-agent-btn kpd-agent-btn-primary","Selecionar pasta");
    pickBtn.type="button";
    const scanBtn = el("button","kpd-agent-btn kpd-agent-btn-secondary","Analisar projeto");
    scanBtn.type="button"; scanBtn.disabled=true;
    const exportBtn = el("button","kpd-agent-btn kpd-agent-btn-secondary","Exportar JSON");
    exportBtn.type="button"; exportBtn.disabled=true;
    actions.append(pickBtn, scanBtn, exportBtn);
    const result = el("div","kpd-agent-result");
    body.append(status, actions, result);
    popover.append(header, body);
    root.append(trigger, popover);
    document.body.append(root);

    const picker = el("input");
    picker.type="file"; picker.id="kpd-agent-picker"; picker.multiple=true;
    picker.setAttribute("webkitdirectory",""); picker.setAttribute("directory","");
    picker.style.display="none";
    document.body.append(picker);

    window.KoreProjectDoctorAgent = {
      version: VERSION,
      analisar: async (files) => {
        selected = Array.from(files || []);
        return await runScan();
      },
      resumo: () => lastReport ? lastReport.summary : null,
      ultimoRelatorio: () => lastReport,
      limpar: () => { selected=[]; lastReport=null; scanBtn.disabled=true; exportBtn.disabled=true; result.innerHTML=""; status.textContent="Pronto."; },
    };

    trigger.addEventListener("click", ()=>{ popover.hidden = !popover.hidden; });
    close.addEventListener("click", ()=>{ popover.hidden = true; });
    picker.addEventListener("change", ()=>{
      selected = Array.from(picker.files || []);
      lastReport = null;
      scanBtn.disabled = selected.length === 0;
      exportBtn.disabled = true;
      result.innerHTML = "";
      status.textContent = selected.length ? selected.length+" arquivo(s) selecionado(s)." : "Pronto.";
    });
    pickBtn.addEventListener("click", ()=> picker.click());
    scanBtn.addEventListener("click", async ()=>{
      scanBtn.disabled = true;
      scanBtn.textContent = "Analisando…";
      try {
        await runScan();
      } finally {
        scanBtn.disabled = false;
        scanBtn.textContent = "Analisar projeto";
      }
    });
    exportBtn.addEventListener("click", ()=>{
      if (!lastReport) return;
      const blob = new Blob([JSON.stringify(lastReport, null, 2)], {type: "application/json"});
      const url = URL.createObjectURL(blob);
      const a = el("a"); a.href = url; a.download = "kore-project-doctor-report.json"; a.click();
      setTimeout(()=>URL.revokeObjectURL(url), 1000);
    });

    async function runScan() {
      if (selected.length === 0) { status.textContent = "Selecione uma pasta primeiro."; return; }
      if (selected.length > MAX_FILES) throw new Error("Limite de 10.000 arquivos excedido.");
      const prepared = []; let bytes = 0;
      for (const file of selected) {
        const path = pathOf(file), dot = path.lastIndexOf("."), ext = dot >= 0 ? path.slice(dot).toLowerCase() : "";
        if (!path || ignored(path)) continue;
        let content;
        if (SOURCE_EXT.has(ext) && file.size <= MAX_FILE_BYTES) {
          bytes += file.size || 0;
          if (bytes > MAX_TOTAL_BYTES) throw new Error("Limite de 100 MB de leitura excedido.");
          try { content = await file.text(); } catch (_) { content = null; }
        }
        prepared.push({ name: file.name, webkitRelativePath: file.webkitRelativePath, size: file.size, __kpdText: content });
      }
      lastReport = scanFiles(prepared);
      renderResult();
      status.textContent = "Análise concluída · "+lastReport.summary.findings+" achado(s).";
      exportBtn.disabled = false;
    }

    function renderResult() {
      if (!lastReport) return;
      result.innerHTML = "";
      const s = lastReport.summary;
      const score = s.score;
      const badge = el("div","kpd-agent-score");
      badge.innerHTML = score ? `<strong>${score.score} / 100</strong> <span class="kpd-agent-grade">${score.grade}</span>` : "—";
      const critico = document.createElement("div");
      critico.className = "kpd-agent-meta";
      critico.textContent = `${s.severity.critical} crítico · ${s.severity.high} alto · ${s.severity.medium} médio · ${s.severity.low} baixo`;
      const lista = el("ul","kpd-agent-list");
      const top = lastReport.findings.slice(0, 5);
      for (const f of top) {
        const li = el("li","kpd-agent-item");
        li.innerHTML = `<span class="kpd-agent-code">${f.code}</span> <span class="kpd-agent-text">${f.title}</span> <span class="kpd-agent-file">${f.file}${f.line?": "+f.line:""}</span>`;
        lista.append(li);
      }
      if (lastReport.findings.length > 5) {
        const li = el("li","kpd-agent-item kpd-agent-more");
        li.textContent = `… e mais ${lastReport.findings.length - 5} achado(s).`;
        lista.append(li);
      }
      result.append(badge, critico, lista);
    }

    document.addEventListener("click", (e)=>{
      if (!popover.hidden && !root.contains(e.target)) popover.hidden = true;
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", initAgent, {once:true});
  else initAgent();

})();
