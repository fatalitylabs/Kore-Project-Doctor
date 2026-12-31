const test = require("node:test");
const assert = require("node:assert/strict");
require("../index.js");
const core = globalThis.KoreProjectDoctorCore;

function file(name, text, size = Buffer.byteLength(text)) {
  return { name: name.split("/").pop(), webkitRelativePath: name, size, __kpdText: text };
}

test("detects the expected security and quality patterns", () => {
  const report = core.scanFiles([
    file("demo/app.py", "password = 'this-is-a-test-secret'\neval(user_input)\nos.system(command)\ncur.execute('SELECT * FROM users WHERE id=' + user_id)\nexcept Exception:\nTODO: review\n"),
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "venv/")
  ]);
  const codes = new Set(report.findings.map(item => item.code));
  for (const code of ["SEC001","SEC002","SEC003","SEC004","BUG001","BUG002"]) assert.ok(codes.has(code), code);
  assert.equal(report.summary.sourceFiles, 1);
});

test("ignores dependency directories", () => {
  const report = core.scanFiles([
    file("demo/node_modules/bad.js", "eval(x)"),
    file("demo/src/good.js", "console.log('ok')")
  ]);
  assert.equal(report.summary.sourceFiles, 1);
  assert.ok(!report.findings.some(item => item.code === "SEC002"));
});

test("recognizes documentation at selected project root", () => {
  const report = core.scanFiles([
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "node_modules/"),
    file("demo/src/index.ts", "export const ok = true;")
  ]);
  assert.ok(!report.findings.some(item => item.code === "STR001" || item.code === "STR002"));
});

test("reports missing root documentation but not nested documentation", () => {
  const report = core.scanFiles([
    file("demo/src/README.md", "# nested"),
    file("demo/src/.gitignore", "ignored"),
    file("demo/src/index.js", "const ok = true;")
  ]);
  assert.ok(report.findings.some(item => item.code === "STR001"));
  assert.ok(report.findings.some(item => item.code === "STR002"));
});

test("generates a Markdown report without absolute local paths", () => {
  const report = core.scanFiles([file("demo/app.js", "eval(input)")]);
  const markdown = core.markdownReport(report);
  assert.match(markdown, /Kore Project Doctor/);
  assert.match(markdown, /SEC002/);
  assert.doesNotMatch(markdown, /\/home\/|C:\\\\Users\\\\/);
});

test("accepts exactly 10,000 files", () => {
  const files = Array.from({length:10000},(_,i)=>file("demo/"+i+".js",""));
  const report = core.scanFiles(files);
  assert.equal(report.summary.sourceFiles, 10000);
});

test("rejects an excessive file count above the 10,000-file limit", () => {
  assert.throws(() => core.scanFiles(Array.from({length:10001},(_,i)=>file("demo/"+i+".js",""))), /10.000/);
});


test("JSON report is serializable and keeps a stable summary", () => {
  const report = core.scanFiles([
    file("demo/src/app.js", "eval(input)"),
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "node_modules/")
  ]);
  const parsed = JSON.parse(JSON.stringify(report));
  assert.equal(parsed.product, "Kore Project Doctor");
  assert.equal(parsed.summary.findings, parsed.findings.length);
  assert.equal(parsed.findings[0].code, "SEC002");
});

test("Markdown export includes summary and actionable finding location", () => {
  const report = core.scanFiles([
    file("demo/src/app.js", "eval(input)"),
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "node_modules/")
  ]);
  const markdown = core.markdownReport(report);
  assert.match(markdown, /## Resumo/);
  assert.match(markdown, /SEC002/);
  assert.ok(markdown.includes("demo/src/app.js, linha 1"));
  assert.match(markdown, /revisão humana/);
});

test("skips individual files above the one-megabyte limit", () => {
  const report = core.scanFiles([
    file("demo/huge.js", "eval(input)", 1000001),
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "node_modules/")
  ]);
  assert.equal(report.summary.sourceFiles, 1);
  assert.equal(report.summary.skippedLarge, 1);
  assert.equal(report.findings.length, 0);
});

test("rejects total source reads above one hundred megabytes", () => {
  const files = Array.from({length:101},(_,i)=>file("demo/"+i+".js","",1000000));
  assert.throws(() => core.scanFiles(files), /100 MB/);
});

test("does not flag ordinary environment-variable configuration as a hardcoded secret", () => {
  const report = core.scanFiles([
    file("demo/config.js", "const apiKey = process.env.API_KEY;\\nconst password = config.password;"),
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "node_modules/")
  ]);
  assert.ok(!report.findings.some(item => item.code === "SEC001"));
});

test("reports language counts and stable severity buckets", () => {
  const report = core.scanFiles([
    file("demo/a.py", "print('ok')"),
    file("demo/b.ts", "export const ok = true;"),
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "node_modules/")
  ]);
  assert.equal(report.summary.sourceFiles, 2);
  assert.equal(report.languages.py, 1);
  assert.equal(report.languages.ts, 1);
  assert.deepEqual(report.summary.severity, {critical:0,high:0,medium:0,low:0,info:0});
});


test("attaches actionable remediation and a safe Kore-agent prompt to findings", () => {
  const report = core.scanFiles([
    file("demo/src/app.js", "eval(userInput)"),
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "node_modules/")
  ]);
  const finding = report.findings.find(item => item.code === "SEC002");
  assert.ok(finding);
  assert.match(finding.remediation.title, /execução dinâmica/i);
  assert.ok(finding.remediation.steps.length >= 3);
  assert.match(finding.agentPrompt, /demo\/src\/app.js/);
  assert.match(finding.agentPrompt, /somente se o achado for confirmado/i);
  assert.match(finding.agentPrompt, /Não revele.*segredos/i);
});

test("creates remediation prompts for each known diagnostic rule", () => {
  const cases = [
    ["SEC001","password = 'example-secret-value'"],
    ["SEC002","eval(input)"],
    ["SEC003","os.system(command)"],
    ["SEC004","db.execute('SELECT * FROM t WHERE id=' + user_id)"],
    ["BUG001","// TODO: finish"],
    ["BUG002","except Exception:"]
  ];
  for (const [code, source] of cases) {
    const report = core.scanFiles([
      file("demo/src/app.py", source),
      file("demo/README.md", "# Demo"),
      file("demo/.gitignore", "venv/")
    ]);
    const finding = report.findings.find(item => item.code === code);
    assert.ok(finding, code);
    assert.ok(finding.remediation.advice.length > 20, code);
    assert.ok(finding.agentPrompt.includes("PLANO SUGERIDO"), code);
  }
});

test("Markdown export includes the repair guidance and copy-ready agent prompt", () => {
  const report = core.scanFiles([
    file("demo/src/app.js", "eval(input)"),
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "node_modules/")
  ]);
  const markdown = core.markdownReport(report);
  assert.match(markdown, /Como resolver/);
  assert.match(markdown, /Prompt para o agente de IA do Kore/);
  assert.match(markdown, /Abra o arquivo e leia o contexto/);
});

test("does not include detected secret values in the remediation prompt", () => {
  const secret = "super-secret-value-never-copy";
  const report = core.scanFiles([
    file("demo/src/config.js", "const apiKey = '" + secret + "';"),
    file("demo/README.md", "# Demo"),
    file("demo/.gitignore", "node_modules/")
  ]);
  const finding = report.findings.find(item => item.code === "SEC001");
  assert.ok(finding);
  assert.doesNotMatch(finding.agentPrompt, new RegExp(secret));
});


test("preserves root documentation metadata when the browser omits file contents", () => {
  const report = core.scanFiles([
    { name: "README.md", webkitRelativePath: "demo/README.md", size: 20 },
    { name: ".gitignore", webkitRelativePath: "demo/.gitignore", size: 10 },
    file("demo/src/app.js", "const ok = true;")
  ]);
  assert.ok(!report.findings.some(item => item.code === "STR001" || item.code === "STR002"));
});

test("reports the same release version as the plugin manifest", () => {
  const manifest = require("../kore.json");
  const report = core.scanFiles([file("demo/app.js", "const ok = true;")]);
  assert.equal(report.version, manifest.version);
  assert.equal(manifest.version, "2.1.0");
});


test("detects a nested project root when a parent workspace is selected", () => {
  const report = core.scanFiles([
    file("Site/HyperForge-V18.3-Cinematic-Release/package.json", '{"name":"hyperforge"}'),
    file("Site/HyperForge-V18.3-Cinematic-Release/README.md", "# HyperForge"),
    file("Site/HyperForge-V18.3-Cinematic-Release/.gitignore", "node_modules/"),
    file("Site/HyperForge-V18.3-Cinematic-Release/src/main.js", "const ready = true;")
  ]);
  assert.equal(core.detectProjectRoot([
    file("Site/HyperForge-V18.3-Cinematic-Release/package.json", "{}"),
    file("Site/HyperForge-V18.3-Cinematic-Release/README.md", "# HyperForge"),
    file("Site/HyperForge-V18.3-Cinematic-Release/.gitignore", "node_modules/")
  ]), "Site/HyperForge-V18.3-Cinematic-Release");
  assert.ok(!report.findings.some(item => item.code === "STR001" || item.code === "STR002"));
});

test("prefers a nested project manifest over workspace-level documentation", () => {
  const report = core.scanFiles([
    file("workspace/README.md", "# Workspace"),
    file("workspace/app/package.json", '{"name":"app"}'),
    file("workspace/app/src/index.js", "const ready = true;")
  ]);
  assert.ok(report.findings.some(item => item.code === "STR001"));
  assert.ok(report.findings.some(item => item.code === "STR002"));
});


test("ignores archived checkpoint copies when scanning source files", () => {
  const report = core.scanFiles([
    file("HyperForge/site/engine/stage.js", "const live = true;"),
    file("HyperForge/checkpoints/RODADA2/site/engine/stage.js", "const archived = true;"),
    file("HyperForge/checkpoints/RODADA2/DIST-site/engine/environment.js", "eval(input)")
  ]);
  assert.equal(report.summary.sourceFiles, 1);
  assert.ok(!report.findings.some(item => item.file.includes("checkpoints")));
});

test("does not flag a broad exception used by a bounded retry with re-raise", () => {
  const report = core.scanFiles([
    file("HyperForge/tools/capture-commercial.py", [
      "for attempt in range(3):",
      "    try:",
      "        op_revoke(api, license_id, 'cleanup')",
      "        break",
      "    except Exception:",
      "        if attempt == 2:",
      "            raise",
      "        sleep(3)"
    ].join("\n")),
    file("HyperForge/README.md", "# HyperForge"),
    file("HyperForge/.gitignore", "node_modules/")
  ]);
  assert.ok(!report.findings.some(item => item.code === "BUG002"));
});

test("continues flagging broad exceptions without a bounded retry pattern", () => {
  const report = core.scanFiles([
    file("HyperForge/app.py", "try:\n    run()\nexcept Exception:\n    pass"),
    file("HyperForge/README.md", "# HyperForge"),
    file("HyperForge/.gitignore", "node_modules/")
  ]);
  assert.ok(report.findings.some(item => item.code === "BUG002"));
});
