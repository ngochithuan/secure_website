'use strict';
/**
 * Build report/report.html from the template + latest test results, then
 * print it to ../report.pdf with headless Chromium.
 *
 *     npm run report
 */
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const HERE = __dirname;
const ROOT = path.resolve(HERE, '..');
const res = JSON.parse(fs.readFileSync(path.join(ROOT, 'evidence', 'test-results.json'), 'utf8'));
const rows = res.results;
const e = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

// ---- summary (section 7)
const cats = {};
for (const r of rows) {
  cats[r.category] = cats[r.category] || [0, 0];
  cats[r.category][0] += 1;
  cats[r.category][1] += r.status === 'PASS' ? 1 : 0;
}
const passed = rows.filter((r) => r.status === 'PASS').length;
let summary = `<p><b>Result: ${passed}/${rows.length} tests passed</b> (run ${e(res.generated)}, `
  + '<code>npm test</code>). Required minimum: 5 authentication, 10 authorization, '
  + '3 injection/input-validation, 2 audit-log tests.</p>'
  + "<table class='small' style='width:60%'><tr><th>Category</th><th class='c'>Tests</th><th class='c'>Passed</th></tr>"
  + Object.entries(cats).map(([k, [n, p]]) => `<tr><td>${e(k)}</td><td class='c'>${n}</td><td class='c'>${p}</td></tr>`).join('')
  + "</table><table class='small'><thead><tr><th>ID</th><th>User / role</th><th>Request / action</th>"
  + "<th>Expected result</th><th>Actual result (abridged)</th><th class='c'>Status</th></tr></thead>";
for (const r of rows) {
  const actual = r.actual.length < 150 ? r.actual : `${r.actual.slice(0, 147)}…`;
  summary += `<tr><td>${e(r.id)}</td><td>${e(r.role)}</td><td>${e(r.action)}</td><td>${e(r.expected)}</td>`
    + `<td>${e(actual)}</td><td class='c ${r.status.toLowerCase()}'>${r.status}</td></tr>`;
}
summary += '</table>';

// ---- appendix A (full)
let appA = "<table class='small'><thead><tr><th style='width:4%'>ID</th><th style='width:11%'>Preconditions</th>"
  + "<th style='width:9%'>User / role</th><th style='width:14%'>Request / action</th><th style='width:12%'>Expected</th>"
  + "<th style='width:17%'>Actual</th><th style='width:5%'>Status</th><th>Evidence</th></tr></thead>";
for (const r of rows) {
  const ev = r.evidence.map(e).join('<br>') || 'HTTP status / DB values in <i>Actual</i>';
  appA += `<tr><td>${e(r.id)}<br><span class='note'>${e(r.category)}</span></td><td>${e(r.pre)}</td>`
    + `<td>${e(r.role)}</td><td>${e(r.action)}</td><td>${e(r.expected)}</td><td>${e(r.actual)}</td>`
    + `<td class='${r.status.toLowerCase()}'>${r.status}</td><td class='mono' style='font-size:6.6pt'>${ev}</td></tr>`;
}
appA += '</table>';

// ---- appendix B (selected screenshots)
const shots = ['04-admin-users-roles', '06-student-own-grades', '07-lecturer-roster-grade-saved',
  '08-registrar-enrollment', '09-denied-idor', '11-denied-lecturer-unassigned', '12-denied-registrar-grade',
  '13-denied-admin-grades', '16-sqli-search', '17-xss-escaped', '20-hashed-passwords', '21-db-privileges',
  '22-audit-append-only', '24-audit-log-denied-verified'];
let appB = "<div class='shots'>";
for (const s of shots) {
  const p = path.join(ROOT, 'evidence', 'screenshots', `${s}.png`);
  if (fs.existsSync(p)) appB += `<div><img class='shot' src='file://${p}'><br>${e(s)}.png</div>`;
}
appB += '</div>';

const out = fs.readFileSync(path.join(HERE, 'report_template.html'), 'utf8')
  .replace('<!--TEST_SUMMARY-->', summary)
  .replace('<!--TEST_APPENDIX-->', appA)
  .replace('<!--SCREENSHOTS-->', appB);
fs.writeFileSync(path.join(HERE, 'report.html'), out);

const chrome = ['chromium', 'google-chrome', 'chromium-browser']
  .map((c) => spawnSync('which', [c], { encoding: 'utf8' })).find((r) => r.status === 0);
if (!chrome) {
  console.log('Chromium not found: open report/report.html in a browser and print to PDF');
  process.exit(0);
}
const r = spawnSync(chrome.stdout.trim(), ['--headless=new', '--disable-gpu', '--no-sandbox', '--no-pdf-header-footer',
  '--allow-file-access-from-files', `--print-to-pdf=${path.join(ROOT, 'report.pdf')}`,
  `file://${path.join(HERE, 'report.html')}`], { stdio: 'ignore', timeout: 180000 });
console.log(r.status === 0 ? `wrote ${path.join(ROOT, 'report.pdf')}` : 'PDF generation failed');
