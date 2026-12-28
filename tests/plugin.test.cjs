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

test("rejects an excessive file count", () => {
  assert.throws(() => core.scanFiles(Array.from({length:5001},(_,i)=>file("demo/"+i+".js",""))), /5.000/);
});
