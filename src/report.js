'use strict';
// Annotations on the offending lines and a job summary table.

const ICON = { Malicious: '🔴', Suspicious: '🟠', Safe: '🟢', 'No verdict': '⚪', 'Could not check': '⚫' };

// Workflow-command values must not contain raw newlines, % or the
// separators used by the command syntax.
const esc = s => String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
const escProp = s => esc(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
const md = s => String(s).replace(/\|/g, '\\|');

function annotation(row, w, failOn) {
  const level = row.verdict === 'Malicious' || failOn === 'suspicious' ? 'error' : 'warning';
  const msg = `${row.url} was rated ${row.verdict} by Scanify. Check it at https://scanify.to before keeping it in the docs.`;
  return `::${level} file=${escProp(w.file)},line=${w.line},title=${escProp(row.verdict + ' link')}::${esc(msg)}`;
}

function summaryMarkdown(rows, counts, { failOn, failure, files }) {
  const out = [];
  out.push('## 🛡️ Scanify Link Check', '');
  if (failure) out.push(`> ⚠️ ${failure}. The links below were not checked.`, '');
  out.push(`Checked **${rows.length}** unique link(s) in **${files}** file(s).`, '');
  out.push('| Verdict | Links |', '| --- | --- |');
  out.push(`| ${ICON.Malicious} Malicious | ${counts.malicious} |`);
  out.push(`| ${ICON.Suspicious} Suspicious | ${counts.suspicious} |`);
  out.push(`| ${ICON.Safe} Safe | ${counts.safe} |`);
  out.push(`| ${ICON['No verdict']} No verdict | ${counts.unrated} |`);
  out.push(`| ${ICON['Could not check']} Could not check | ${counts.errors} |`);
  if (counts.skipped) out.push(`| Over max-links, not checked | ${counts.skipped} |`);
  out.push('');

  const flagged = rows.filter(r => r.verdict === 'Malicious' || r.verdict === 'Suspicious');
  if (flagged.length) {
    out.push('### Flagged links', '', '| Verdict | Link | Found in |', '| --- | --- | --- |');
    for (const r of flagged) {
      const places = r.where.slice(0, 5).map(w => `\`${md(w.file)}:${w.line}\``).join(', ') + (r.where.length > 5 ? ` +${r.where.length - 5} more` : '');
      out.push(`| ${ICON[r.verdict]} ${r.verdict} | \`${md(r.url)}\` | ${places} |`);
    }
    out.push('');
  } else if (!failure) {
    out.push('No malicious or suspicious links found.', '');
  }
  out.push(`<sub>Fails on: **${failOn}**. "No verdict" means Scanify found no threat signal but could not confirm the link is safe. Free basic verdicts by [Scanify](https://scanify.to).</sub>`, '');
  return out.join('\n');
}

module.exports = { annotation, summaryMarkdown };
