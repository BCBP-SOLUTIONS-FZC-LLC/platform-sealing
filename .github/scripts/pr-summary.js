// Posts or updates a single PR comment summarising CI job results.
// Invoked by ci.yml via actions/github-script (keeps JS out of YAML).
const needs = JSON.parse(process.env.NEEDS_JSON || '{}');

function icon(r) {
  if (r === 'success') return '✅';
  if (r === 'skipped') return '⏭️';
  if (r === 'cancelled') return '🚫';
  return '❌';
}

const pkgPct = needs['validate-test']?.outputs?.pkg_pct;
const corePct = needs['validate-test']?.outputs?.core_pct;

const rows = [
  ['Tests, race detector, contract fixtures, fuzz smoke', 'validate-test'],
  ['Coverage ≥ 98% (pkg/ without sealtest, internal/core/)', 'validate-test'],
  ['Code quality, arch-lint, observability standard, vulnerabilities', 'validate-quality'],
  ['OWASP Dependency-Check (CVSS ≥ 7)', 'validate-dependencies'],
  ['Trivy CVE scan (module graph)', 'trivy'],
  ['Consumer smoke test (public API from outside the module)', 'smoke'],
  ['End-to-end suite (real OpenBao, TSA, PKI and the published augmenter)', 'e2e'],
];

const table = rows
  .map(function (row) {
    const label = row[0];
    const key = row[1];
    const r = needs[key]?.result || 'skipped';
    // The coverage row shows the two gated figures, not the whole-repo total.
    const value = (label.startsWith('Coverage') && pkgPct && corePct)
      ? 'pkg/ ' + parseFloat(pkgPct).toFixed(1) + '%, internal/core/ ' + parseFloat(corePct).toFixed(1) + '%'
      : '`' + r + '`';
    return '| ' + icon(r) + ' | ' + label + ' | ' + value + ' |';
  })
  .join('\n');

const allPassed = rows.every(function (row) {
  return needs[row[1]]?.result === 'success';
});
const headline = allPassed
  ? '✅ All checks passed — ready to merge'
  : '❌ Some checks failed';

const marker = '<!-- ci-pr-summary -->';
const body = [
  marker,
  '## ' + headline,
  '',
  '| | Check | Result |',
  '|---|---|---|',
  table,
  '',
  '🧪 The manual **E2E** workflow runs the same suite against an augmenter built from any ref',
  '🔍 [Security tab](https://github.com/' +
    context.repo.owner +
    '/' +
    context.repo.repo +
    '/security)',
].join('\n');

const { data: comments } = await github.rest.issues.listComments({
  ...context.repo,
  issue_number: context.issue.number,
});
const existing = comments.find(function (c) {
  return c.body?.startsWith(marker);
});

if (existing) {
  await github.rest.issues.updateComment({
    ...context.repo,
    comment_id: existing.id,
    body,
  });
} else {
  await github.rest.issues.createComment({
    ...context.repo,
    issue_number: context.issue.number,
    body,
  });
}
