/* Kore Project Doctor — offline, read-only UI plugin.
 * The installer loads kore.json, index.js and style.css.
 * No network, storage, project execution or automatic file access.
 */
(() => {
  "use strict";
  const SKIP_DIRS = new Set([".git",".hg",".svn",".venv","venv","env","node_modules","__pycache__",".pytest_cache",".mypy_cache",".ruff_cache","dist","build","target","vendor",".next",".nuxt","coverage","checkpoints"]);
  const SOURCE_EXT = new Set([".py",".js",".jsx",".mjs",".cjs",".ts",".tsx",".java",".kt",".kts",".go",".rs",".cs",".php",".rb",".swift",".c",".h",".cpp",".hpp",".html",".css",".scss",".sh",".ps1",".sql"]);
  const VERSION = "1.5.3";
  const MAX_FILE_BYTES = 1000000, MAX_FILES = 10000, MAX_TOTAL_BYTES = 100000000;
  const RULES = [
    ["SEC001","critical","Possível segredo hardcoded",/(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\s*[:=]\s*['"][^'"]{8,}['"]/i],
    ["SEC002","high","Uso de eval()",/\beval\s*\(/],
    ["SEC003","high","Execução de comando potencialmente insegura",/(?:shell\s*=\s*true|os\.system\s*\()/i],
    ["SEC004","medium","Possível SQL montado por concatenação",/(?:execute|executemany)\s*\([^)]*(?:\+\s*[A-Za-z_]|\bf['"])/i],
    ["BUG001","low","Marcador TODO/FIXME/HACK",/\b(?:TODO|FIXME|HACK|XXX)\b/],
    ["BUG002","medium","Tratamento de exceção excessivamente amplo",/\bexcept\s+(?:Exception|BaseException)\s*:/]
  ];
  const REMEDIATIONS = {
    SEC001:{title:"Remover segredo do código",advice:"Mova o valor para uma variável de ambiente ou cofre de segredos. Se a credencial já foi compartilhada ou enviada ao Git, revogue-a e gere outra; apagar do arquivo não invalida a credencial antiga.",steps:["Identifique qual credencial é e confirme se é real sem revelar seu valor.","Substitua a constante por leitura de variável de ambiente ou secret manager.","Atualize a configuração de execução e a documentação com um exemplo sem segredo.","Se houve commit ou exposição, oriente a rotação/revogação da credencial."]},
    SEC002:{title:"Eliminar execução dinâmica insegura",advice:"Evite eval(). Use JSON.parse para JSON, um parser específico ou uma tabela explícita de operações permitidas. Valide entradas e tipos antes de processá-las.",steps:["Identifique a origem e o formato esperado da entrada.","Substitua eval por parser ou lógica explícita e restrita.","Valide esquema, tipos e valores permitidos.","Adicione testes para entradas válidas, inválidas e maliciosas."]},
    SEC003:{title:"Executar comandos com argumentos seguros",advice:"Prefira APIs de subprocesso com lista de argumentos e shell desativado. Valide comandos e parâmetros por allowlist; não concatene entrada do usuário em comandos.",steps:["Mapeie o comando e os argumentos realmente necessários.","Use subprocess.run([...], shell=False) ou API equivalente da linguagem.","Valide caminhos e parâmetros com allowlist e tratamento de erros.","Adicione testes com espaços, caracteres especiais e entradas inesperadas."]},
    SEC004:{title:"Usar consultas SQL parametrizadas",advice:"Separe o SQL dos valores usando placeholders suportados pelo driver. Não monte consultas concatenando entrada, mesmo após uma tentativa de sanitização.",steps:["Identifique o driver e o formato de placeholder esperado.","Converta a consulta para parâmetros vinculados pelo driver.","Mantenha nomes de tabelas/colunas dinâmicos em allowlists, se necessários.","Teste valores com aspas, caracteres especiais e entradas maliciosas."]},
    BUG001:{title:"Resolver ou documentar o TODO",advice:"Verifique se o comentário ainda representa trabalho pendente. Implemente a tarefa, abra uma issue com contexto ou remova o marcador se já estiver resolvido.",steps:["Leia o contexto e descubra qual comportamento está pendente.","Implemente a mudança mínima ou registre uma issue com critérios claros.","Adicione ou ajuste testes para o comportamento esperado.","Remova o marcador somente quando a pendência estiver realmente resolvida."]},
    BUG002:{title:"Restringir o tratamento de exceções",advice:"Capture apenas exceções esperadas. Preserve o traceback e o contexto, trate cada falha de forma apropriada e evite ocultar erros inesperados.",steps:["Identifique quais exceções podem ocorrer naquela operação.","Troque a captura genérica por tipos específicos.","Trate recuperação, mensagem e logging sem expor segredos.","Adicione testes para falhas esperadas e para exceções inesperadas."]},
    QLT001:{title:"Dividir arquivo grande em módulos coesos",advice:"Separe responsabilidades em módulos menores, mantendo APIs públicas e comportamento. Evite uma refatoração ampla sem testes de caracterização.",steps:["Identifique responsabilidades e dependências internas do arquivo.","Proponha uma divisão incremental por responsabilidade.","Preserve interfaces públicas e ordem de inicialização.","Rode testes antes e depois e compare o comportamento."]},
    STR001:{title:"Adicionar documentação inicial",advice:"Crie um README com propósito, requisitos, instalação, configuração, execução e exemplos reais do projeto.",steps:["Inspecione manifests e estrutura para confirmar linguagem e comandos.","Documente instalação e configuração sem inventar comandos.","Inclua exemplo mínimo de uso e como executar testes.","Não inclua tokens, credenciais ou caminhos pessoais."]},
    STR002:{title:"Adicionar um .gitignore adequado",advice:"Ignore artefatos gerados, caches, ambientes virtuais, arquivos locais e segredos, mas preserve código-fonte, manifests e lockfiles necessários ao projeto.",steps:["Detecte linguagens, frameworks e ferramentas usados no repositório.","Adicione padrões de build, cache, ambiente local e arquivos de segredo.","Mantenha lockfiles e arquivos de configuração de exemplo versionados.","Confira git status para garantir que arquivos necessários não foram ocultados."]},
    DEP001:{title:"Corrigir o manifesto package.json",advice:"Corrija a sintaxe JSON preservando scripts, dependências, versões e metadados existentes. Não atualize dependências como parte dessa correção, a menos que seja necessário e autorizado.",steps:["Leia o arquivo completo e localize o erro de sintaxe ou codificação.","Faça a menor correção possível preservando todos os campos e versões.","Valide com um parser JSON e com o gerenciador de pacotes do projeto.","Rode os testes e informe exatamente o que foi alterado."]}
  };
  function buildAgentPrompt(finding, remediation) {
    const r=remediation || REMEDIATIONS[finding.code] || {title:"Investigar o achado",advice:"Inspecione o contexto antes de propor alterações.",steps:["Confirme se o achado é real.","Explique o risco e proponha a menor correção segura.","Adicione testes e valide a mudança."]};
    return [
      "Atue como engenheiro de software sênior neste projeto Kore.",
      "Investigue e corrija o achado abaixo com uma alteração mínima, segura e compatível com a arquitetura existente.",
      "",
      "ACHADO: "+finding.code+" — "+finding.title,
      "GRAVIDADE: "+finding.severity,
      "ARQUIVO: "+finding.file,
      "LINHA APROXIMADA: "+(finding.line || "não informada"),
      "DESCRIÇÃO DO SCANNER: "+finding.message,
      "ORIENTAÇÃO: "+r.advice,
      "",
      "PLANO SUGERIDO:",
      ...r.steps.map((step,index)=>(index+1)+". "+step),
      "",
      "REGRAS OBRIGATÓRIAS:",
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
      "Comece pela inspeção do contexto. Depois apresente um plano curto e execute a correção segura."
    ].join("\n");
  }
  function enrichFinding(finding) {
    const remediation=REMEDIATIONS[finding.code] || {title:"Investigar o achado",advice:"Confirme o contexto antes de alterar o projeto.",steps:["Inspecione o trecho e confirme se o padrão representa um problema real.","Implemente a menor correção compatível com a arquitetura.","Adicione testes e valide a mudança."]};
    return {...finding,remediation:{title:remediation.title,advice:remediation.advice,steps:remediation.steps},agentPrompt:buildAgentPrompt(finding,remediation)};
  }
  const ORDER = {critical:0,high:1,medium:2,low:3};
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
    const before = lines.slice(Math.max(0,index-8),index).join("\\n");
    const after = lines.slice(index+1,Math.min(lines.length,index+9)).join("\\n");
    return /for\\s+\\w+\\s+in\\s+range\\s*\\(/.test(before)
      && /\\braise\\b/.test(after)
      && /\\bsleep\\s*\\(/.test(after);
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
      const path = pathOf(file), lines = content.split(/\r?\n/);
      lines.forEach((line,index) => {
        for (const [code,severity,title,pattern] of RULES) {
          if (code === "BUG002" && isIntentionalRetryCatch(lines,index)) continue;
          if (pattern.test(line)) findings.push({code,severity,title,file:path,line:index+1,message:"Padrão suspeito encontrado. Revise o contexto; isto não confirma uma vulnerabilidade."});
        }
      });
      if (lines.length > 1000) findings.push({code:"QLT001",severity:"low",title:"Arquivo muito extenso",file:path,line:null,message:"Arquivo com "+lines.length+" linhas; avalie dividi-lo em módulos."});
    }
    if (!rootNames.has("readme.md") && !rootNames.has("readme") && !rootNames.has("readme.txt"))
      findings.push({code:"STR001",severity:"low",title:"README não encontrado",file:"README.md",line:null,message:"Adicione documentação inicial com propósito, instalação e uso."});
    if (!rootNames.has(".gitignore"))
      findings.push({code:"STR002",severity:"low",title:".gitignore não encontrado",file:".gitignore",line:null,message:"Considere ignorar ambientes virtuais, dependências e builds."});
    for (let i=0;i<findings.length;i++) findings[i]=enrichFinding(findings[i]);
    findings.sort((a,b)=>(ORDER[a.severity]-ORDER[b.severity]) || a.file.localeCompare(b.file) || ((a.line||0)-(b.line||0)));
    const severity = {critical:0,high:0,medium:0,low:0};
    findings.forEach(item => severity[item.severity]++);
    return {product:"Kore Project Doctor",version:VERSION,generatedAt:new Date().toISOString(),summary:{sourceFiles,findings:findings.length,severity,skippedLarge,skippedUnreadable},languages,findings};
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
    for (const f of report.findings) {
      out.push("### ["+f.severity.toUpperCase()+"] "+f.code+" — "+f.title,"","- Arquivo: "+f.file+(f.line?", linha "+f.line:""),"- "+f.message,"","**Como resolver:** "+(f.remediation?f.remediation.advice:"Confirme o contexto antes de alterar o projeto."));
      if(f.agentPrompt)out.push("","**Prompt para o agente de IA do Kore:**","","~~~text",f.agentPrompt,"~~~");
      out.push("");
    }
    out.push("> Esta ferramenta não substitui testes, linters, SAST especializado ou revisão profissional.");
    return out.join("\n");
  }
  globalThis.KoreProjectDoctorCore = Object.freeze({scanFiles,markdownReport,buildAgentPrompt,enrichFinding,detectProjectRoot});
  if (typeof document === "undefined") return;
  const el=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;};

  function init() {
    if (!document.body) return;
    const previousRoot=document.getElementById("kpd-root");
    if(previousRoot) previousRoot.remove();
    if(globalThis.__kpdEscapeHandler) document.removeEventListener("keydown",globalThis.__kpdEscapeHandler);
    const root=el("div"); root.id="kpd-root"; root.className="kpd-root";
    const launcher=el("button","kpd-launcher");
    launcher.type="button"; launcher.setAttribute("aria-label","Abrir Kore Project Doctor");
    launcher.append(el("span","kpd-launcher-mark","✳"),el("span","","Project Doctor"));
    const panel=el("section","kpd-panel"); panel.hidden=true; panel.setAttribute("aria-label","Kore Project Doctor");
    const header=el("header","kpd-header"),brand=el("div","kpd-brand");
    const logo=el("div","kpd-logo","✳"),brandCopy=el("div","kpd-brand-copy");
    const brandTitle=el("div","kpd-brand-title","Kore Project Doctor");
    const brandSubtitle=el("div","kpd-brand-subtitle","DIAGNÓSTICO LOCAL  •  SOMENTE LEITURA");
    brandTitle.setAttribute("style","display:block!important;width:100%!important;margin:0!important;padding:0!important;font-size:15px!important;font-weight:800!important;line-height:1.3!important;white-space:normal!important");
    brandSubtitle.setAttribute("style","display:block!important;width:100%!important;margin:5px 0 0!important;padding:0!important;font-size:10px!important;font-weight:750!important;line-height:1.45!important;letter-spacing:.06em!important;white-space:normal!important;color:#b7c4df!important");
    brandCopy.append(brandTitle,brandSubtitle);
    brand.append(logo,brandCopy);
    const headerRight=el("div","kpd-header-actions"),version=el("span","kpd-version","v"+VERSION),close=el("button","kpd-close","×");
    close.type="button";close.setAttribute("aria-label","Fechar painel");headerRight.append(version,close);header.append(brand,headerRight);
    const intro=el("div","kpd-intro");
    intro.append(el("span","kpd-eyebrow","INSPEÇÃO ESTÁTICA"),el("h2","kpd-heading","Entenda a saúde do seu projeto."),el("p","kpd-subheading","Encontre sinais de risco, qualidade e manutenção. A análise é local e não modifica seus arquivos."));
    const guide=el("details","kpd-guide");guide.open=true;
    const guideSummary=el("summary","kpd-guide-summary");
    guideSummary.append(el("span","kpd-guide-icon","?"),el("span","kpd-guide-label","Como usar o Project Doctor"),el("span","kpd-guide-toggle","＋"));
    const guideBody=el("div","kpd-guide-body");
    const guideLead=el("p","kpd-guide-lead","Guia rápido: da seleção do projeto à correção assistida pelo agente de IA.");
    const guideSteps=el("div","kpd-guide-steps");
    const guideItems=[
      ["01","Selecionar o projeto","Clique em “Escolher pasta do projeto” e selecione a pasta raiz do projeto. O Kore pedirá acesso aos arquivos escolhidos; a leitura acontece nesta sessão."],
      ["02","Executar o diagnóstico","Clique em “Analisar projeto”. Aguarde o status mudar para “Análise concluída”. A ferramenta lê arquivos de código reconhecidos, sem executar o projeto ou alterar seus arquivos."],
      ["03","Entender os indicadores","No bloco “02 / Resumo”, veja quantos arquivos foram lidos, quantos achados foram encontrados e a distribuição por gravidade. Crítico/alto merece prioridade; médio/baixo indica revisão e manutenção."],
      ["04","Localizar um problema","Em “03 / Achados”, use os filtros Todos, Críticos, Altos, Médios e Baixos. Use a busca para localizar código, título ou caminho do arquivo. Abra o cartão para ler a localização e a explicação."],
      ["05","Pedir a correção ao agente IA","Dentro de cada achado, leia “Como resolver” e as etapas sugeridas. Clique em “Copiar prompt para IA”, abra um agente de IA do Kore, cole o prompt e envie. O agente deve inspecionar o contexto, confirmar o problema, propor a menor correção e executar testes. Revise a alteração antes de aceitá-la."],
      ["06","Exportar e compartilhar o relatório","Use “JSON” para dados estruturados ou “Markdown” para um relatório legível. Os botões ficam ao lado de “Analisar projeto” e só ficam ativos após uma análise concluída."]
    ];
    for(const [number,title,description] of guideItems){
      const step=el("article","kpd-guide-step");
      step.append(el("span","kpd-guide-number",number),el("div","kpd-guide-step-copy"));
      const copy=step.lastChild;copy.append(el("strong","",title),el("p","",description));
      guideSteps.append(step);
    }
    const guideNote=el("p","kpd-guide-note","Privacidade e limites: análise local e somente leitura; sem rede, execução de código ou gravação no projeto. Limites atuais: 10.000 arquivos, 100 MB no total e 1 MB por arquivo. Os padrões são heurísticos: um achado não prova, sozinho, que exista uma falha.");
    guideBody.append(guideLead,guideSteps,guideNote);guide.append(guideSummary,guideBody);

    const projectLabel=el("div","kpd-section-heading");
    projectLabel.append(el("span","","01 / PROJETO"),el("small","","Selecione uma pasta para começar"));
    const picker=el("input","kpd-native-picker");picker.type="file";picker.id="kpd-folder-picker";picker.multiple=true;picker.setAttribute("webkitdirectory","");picker.setAttribute("directory","");picker.setAttribute("aria-label","Selecionar pasta do projeto");
    const drop=el("label","kpd-dropzone");drop.htmlFor=picker.id;drop.setAttribute("role","button");drop.setAttribute("tabindex","0");drop.setAttribute("aria-label","Selecionar pasta raiz do projeto");
    drop.setAttribute("style","display:flex!important;align-items:center!important;gap:16px!important;width:calc(100% - 42px)!important;min-height:116px!important;margin:0 21px!important;padding:18px!important;border:1px solid rgba(151,171,255,.42)!important;border-radius:18px!important;background:linear-gradient(135deg,rgba(91,112,190,.24),rgba(30,43,68,.88) 55%,rgba(19,27,43,.96))!important;box-shadow:0 12px 32px rgba(0,0,0,.22),inset 0 1px 0 rgba(255,255,255,.12)!important;color:#f4f6fc!important;text-align:left!important;cursor:pointer!important");
    const dropIcon=el("span","kpd-drop-icon","↥"),dropCopy=el("span","kpd-drop-copy");
    dropIcon.setAttribute("style","display:grid!important;place-items:center!important;flex:0 0 48px!important;width:48px!important;height:48px!important;border:1px solid rgba(164,181,255,.42)!important;border-radius:14px!important;background:linear-gradient(145deg,rgba(129,151,255,.3),rgba(91,111,207,.12))!important;color:#c5d0ff!important;font-size:25px!important");
    dropCopy.setAttribute("style","display:flex!important;flex:1 1 auto!important;min-width:0!important;flex-direction:column!important;align-items:flex-start!important;gap:7px!important;text-align:left!important");
    const dropTitle=el("strong","","SELECIONE A PASTA DO PROJETO");
    dropTitle.setAttribute("style","display:block!important;color:#f4f6ff!important;font-size:12px!important;font-weight:850!important;line-height:1.4!important;letter-spacing:.055em!important");
    const dropDescription=el("small","","Clique para procurar e selecionar a pasta raiz. O Project Doctor vai ler os arquivos localmente, sem enviar nada para a internet ou modificar seu projeto.");
    dropDescription.setAttribute("style","display:block!important;max-width:390px!important;color:#b5c1d8!important;font-size:10px!important;font-weight:500!important;line-height:1.6!important;white-space:normal!important");
    dropCopy.append(dropTitle,dropDescription);
    const dropMeta=el("span","kpd-drop-meta","ESCOLHER PASTA  →");
    dropMeta.setAttribute("style","display:block!important;flex:0 0 auto!important;max-width:135px!important;padding:8px 10px!important;border:1px solid rgba(166,181,255,.3)!important;border-radius:10px!important;background:rgba(112,132,225,.17)!important;color:#d4dcff!important;font-size:9px!important;font-weight:800!important;line-height:1.4!important;text-align:center!important;letter-spacing:.035em!important;overflow-wrap:anywhere!important");
    drop.append(picker,dropIcon,dropCopy,dropMeta);
    const controls=el("div","kpd-controls");
    const scan=el("button","kpd-primary","Analisar projeto");scan.type="button";scan.disabled=true;
    const exportJson=el("button","kpd-secondary","JSON ↓");exportJson.type="button";exportJson.disabled=true;exportJson.setAttribute("aria-label","Exportar relatório JSON");
    const exportMd=el("button","kpd-secondary","Markdown ↓");exportMd.type="button";exportMd.disabled=true;exportMd.setAttribute("aria-label","Exportar relatório Markdown");
    const reset=el("button","kpd-reset","↺ Resetar análise");reset.type="button";reset.disabled=true;reset.setAttribute("aria-label","Limpar análise e selecionar outro projeto");
    controls.append(scan,exportJson,exportMd,reset);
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
    const content=el("div","kpd-content");
    content.setAttribute("aria-label","Conteúdo do diagnóstico");
    content.append(intro,guide,projectLabel,drop,controls,status,summaryHeading,summary,findingsHeading,findingsTools,results,footer);
    panel.append(header,content);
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
        const solution=el("div","kpd-remediation");
        solution.append(el("strong","kpd-remediation-title","Como resolver"),el("p","kpd-remediation-advice",f.remediation?f.remediation.advice:"Inspecione o contexto e confirme o achado antes de alterar o código."));
        const actions=el("div","kpd-remediation-actions"),copy=el("button","kpd-copy-prompt","Copiar prompt para IA");copy.type="button";
        const steps=el("ol","kpd-remediation-steps");
        for(const step of (f.remediation&&f.remediation.steps)||[])steps.append(el("li","",step));
        copy.addEventListener("click",async()=>{
          const prompt=f.agentPrompt||buildAgentPrompt(f);
          try{
            if(navigator.clipboard&&navigator.clipboard.writeText)await navigator.clipboard.writeText(prompt);
            else {const area=el("textarea","kpd-copy-fallback");area.value=prompt;area.setAttribute("readonly","");root.append(area);area.select();const ok=document.execCommand("copy");area.remove();if(!ok)throw new Error("Clipboard indisponível");}
            copy.textContent="Prompt copiado ✓";copy.classList.add("is-copied");
            setTimeout(()=>{copy.textContent="Copiar prompt para IA";copy.classList.remove("is-copied");},2200);
          }catch(error){copy.textContent="Não foi possível copiar";setTimeout(()=>copy.textContent="Copiar prompt para IA",2200);}
        });
        actions.append(copy);solution.append(steps,actions);
        item.append(top,location,el("p","kpd-finding-message",f.message),solution);results.append(item);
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
    drop.addEventListener("keydown",event=>{if(event.key==="Enter"||event.key===" "){event.preventDefault();picker.click();}});
    picker.addEventListener("change",()=>{
      selected=Array.from(picker.files||[]);lastReport=null;scan.disabled=selected.length===0;exportJson.disabled=exportMd.disabled=true;reset.disabled=selected.length===0;
      summary.replaceChildren();results.replaceChildren();search.value="";activeFilter="all";
      for(const [key,node] of filterButtons){node.classList.toggle("is-active",key==="all");node.setAttribute("aria-pressed",key==="all"?"true":"false");}
      const folder=selected.length?pathOf(selected[0]).split("/")[0]:"";
      drop.classList.toggle("has-files",selected.length>0);
      dropMeta.textContent=selected.length?selected.length+" arquivos · "+folder:"Clique para procurar uma pasta";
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
        if(selected.length>MAX_FILES)throw new Error("Limite de 10.000 arquivos por análise excedido.");
        const prepared=[];let bytes=0;
        for(const file of selected){
          const path=pathOf(file),dot=path.lastIndexOf("."),ext=dot>=0?path.slice(dot).toLowerCase():"";
          if(!path||ignored(path))continue;
          let content;
          if(SOURCE_EXT.has(ext)&&file.size<=MAX_FILE_BYTES){
            bytes+=file.size||0;
            if(bytes>MAX_TOTAL_BYTES)throw new Error("Limite de 100 MB de leitura por análise excedido.");
            try{content=await file.text();}catch(_error){content=null;}
          }
          // Preserve metadata for non-source files so root README/.gitignore checks work.
          prepared.push({name:file.name,webkitRelativePath:file.webkitRelativePath,size:file.size,__kpdText:content});
        }
        lastReport=scanFiles(prepared);renderSummary();renderFindings();
        setStatus("Análise concluída · "+lastReport.summary.findings+" achados para revisão.","success");
        exportJson.disabled=exportMd.disabled=false;reset.disabled=false;
      }catch(error){lastReport=null;setStatus("Não foi possível concluir: "+(error&&error.message?error.message:"erro inesperado"),"error");}
      finally{scan.disabled=selected.length===0;scan.textContent="Analisar novamente";}
    });
    reset.addEventListener("click",()=>{
      selected=[];lastReport=null;activeFilter="all";picker.value="";search.value="";
      scan.disabled=true;scan.textContent="Analisar projeto";
      exportJson.disabled=true;exportMd.disabled=true;reset.disabled=true;
      drop.classList.remove("has-files");dropMeta.textContent="Clique para procurar uma pasta";
      summary.replaceChildren();results.replaceChildren();
      for(const [key,node] of filterButtons){node.classList.toggle("is-active",key==="all");node.setAttribute("aria-pressed",key==="all"?"true":"false");}
      findingsCount.textContent="Aguardando análise";
      setStatus("Análise limpa. Selecione uma nova pasta para começar novamente.","success");
    });
    exportJson.addEventListener("click",()=>{if(lastReport)download("kore-project-doctor-report.json",JSON.stringify(lastReport,null,2),"application/json");});
    exportMd.addEventListener("click",()=>{if(lastReport)download("kore-project-doctor-report.md",markdownReport(lastReport),"text/markdown;charset=utf-8");});
    globalThis.__kpdEscapeHandler=event=>{if(event.key==="Escape"&&!panel.hidden)panel.hidden=true;};
    document.addEventListener("keydown",globalThis.__kpdEscapeHandler);
  }
  if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",init,{once:true});else init();
})();
