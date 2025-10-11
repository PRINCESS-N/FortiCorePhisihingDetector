(function(){
  const btn = document.getElementById('analyze');
  const urlInput = document.getElementById('url');
  const keyInput = document.getElementById('apikey');
  const verboseToggle = document.getElementById('verbose');

  const elSummary = document.getElementById('summary');
  const elMeta = document.getElementById('meta');
  const elVerboseBlock = document.getElementById('verbose-block');
  const elChain = document.getElementById('chain');
  const elTLS = document.getElementById('tls');
  const elContent = document.getElementById('content');
  const elRep = document.getElementById('reputation');
  const elDebug = document.getElementById('debug');

  function fmtPercent(n) {
    if (typeof n !== 'number') return 'N/A';
    return Math.round(n * 100) + '%';
  }

  function riskLabel(score) {
    if (score >= 0.6) return {label:'Critical', cls:'risk-critical'};
    if (score >= 0.25) return {label:'High', cls:'risk-high'};
    if (score <= 0.0001) return {label:'No Threat Detected', cls:'risk-none'};
    return {label:'Low', cls:'risk-low'};
  }

  function badge(text, cls) {
    return `<span class="badge ${cls||''}">${text}</span>`;
  }

  function friendly(val, opts={}){
    if (val === null || val === undefined) return opts.na || 'N/A';
    if (typeof val === 'string') return val;
    if (typeof val === 'number' || typeof val === 'boolean') return String(val);
    // Objects/arrays: show a short hint instead of [object Object]
    if (opts.shortJson) {
      try { return JSON.stringify(val); } catch { /* ignore */ }
    }
    return opts.placeholder || '(details available)';
  }

  function row(label, valueHtml){
    return `<div><span>${label}</span><span class="value">${valueHtml}</span></div>`;
  }

  async function copyToClipboard(text){
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fallback
      const ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); } finally { document.body.removeChild(ta); }
      return true;
    }
  }

  function showToast(msg){
    const toast = document.getElementById('toast');
    if (!toast) return;
    toast.textContent = msg;
    toast.classList.remove('hidden');
    toast.classList.add('show');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(()=>{
      toast.classList.remove('show');
      toast.classList.add('hidden');
    }, 1200);
  }

  function renderSummary(data) {
    const risk = riskLabel(data.risk_score ?? data.RiskScore);
    const score = fmtPercent(data.risk_score ?? data.RiskScore);
    const conf = data.confidence ?? data.Confidence;
    const finalURL = data.final_url || data.FinalURL || '';
    const details = data.details || data.Details || {};
    const policyVal = details.policy_decision;
    let policy = 'N/A';
    if (policyVal && typeof policyVal === 'object') {
      const lvl = policyVal.Level || policyVal.level || 'continue';
      const act0 = (policyVal.Actions && policyVal.Actions[0]) || (policyVal.actions && policyVal.actions[0]) || '';
      const sev = policyVal.Severity ?? policyVal.severity;
      const sevText = (sev!=null) ? ` (Severity ${sev})` : '';
      policy = `${lvl} — ${act0 || 'No additional action'}` + sevText;
    } else if (policyVal) {
      policy = friendly(policyVal, {na:'N/A'});
    }
    const allowlisted = details.allowlisted ? 'Yes' : 'No';
    const allowRelax = details.allowlist_content_relaxed ? 'true' : 'false';
    const shortener = details.shortener_detected ? 'Yes' : 'No';
    const shortenerNote = details.shortener_expand_error ? ` — expansion error: ${escapeHtml(details.shortener_expand_error)}` : (details.shortener_expanded ? ' — expanded to final URL' : '');

    elSummary.innerHTML = `
      <div class="kvs">
        ${row('Risk score:', `${badge(score, risk.cls)} <small>(${risk.label})</small>`)}
        ${row('Confidence:', `${Math.round((conf ?? 0)*100)}%`)}
        ${row('Shortener detected:', `${escapeHtml(shortener)}${shortenerNote}`)}
        ${row('Allowlisted:', `${escapeHtml(allowlisted)}`)}
      </div>
    `;

    const normalized = details.normalized || '';
    const regDomain = details.registered_domain || '';
    const targetHost = details.target_host || (details.debug_host || '');
    const started = details.analysis_started_at || '';
    const duration = (details.analysis_duration_seconds!=null) ? `${details.analysis_duration_seconds.toFixed(3)} s` : '';

    const analyzedHTML = `
      <a class="truncate copy-link" href="${escapeAttr(normalized)}" title="${escapeAttr(normalized)}" data-copy="${escapeAttr(normalized)}">${escapeHtml(normalized)}</a>
    `;
    const finalHTML = `
      <a class="truncate copy-link" href="${escapeAttr(finalURL)}" title="${escapeAttr(finalURL)}" data-copy="${escapeAttr(finalURL)}">${escapeHtml(finalURL)}</a>
    `;
    elMeta.innerHTML = `
      <div class="kvs">
        ${row('URL analyzed:', analyzedHTML)}
        ${row('Final URL (resolved):', finalHTML)}
        ${row('Registered domain (first hop):', escapeHtml(regDomain))}
        ${row('Target host:', escapeHtml(targetHost))}
        ${row('Analysis started:', escapeHtml(started))}
        ${row('Duration:', escapeHtml(duration))}
      </div>
    `;
  }

  function renderVerbose(data) {
    const details = data.details || data.Details || {};
    // Redirect chain
    const chain = data.redirect_chain || data.Chain || details.redirect_chain || [];
    elChain.innerHTML = '';
    (chain || []).forEach((u) => {
      const li = document.createElement('li');
      li.innerHTML = `
        <a class="truncate copy-link" title="${escapeAttr(u)}" href="${escapeAttr(u)}" data-copy="${escapeAttr(u)}">${escapeHtml(u)}</a>
      `;
      elChain.appendChild(li);
    });

    // Copy-on-click behavior for links (normal click copies; Ctrl/Cmd-click opens)
    document.querySelectorAll('.copy-link').forEach(a=>{
      a.addEventListener('click', async (e)=>{
        const openInNew = e.ctrlKey || e.metaKey || e.shiftKey || e.button === 1;
        const val = e.currentTarget.getAttribute('data-copy') || '';
        if (!val) return;
        if (openInNew) {
          // allow default open-in-new behavior
          a.setAttribute('target','_blank');
          a.setAttribute('rel','noopener noreferrer');
          return;
        }
        e.preventDefault();
        await copyToClipboard(val);
        showToast('✓ Copied');
      });
    });

    // TLS
    const tlsInfo = details.tls_info || {};
    const tlsValid = details.tls_valid === true;
    const rows = [];
    rows.push(row('TLS valid:', tlsValid ? badge('true','ok') : badge('false','err')));
    if (tlsInfo) {
      if (tlsInfo.Issuer) rows.push(row('Issuer:', escapeHtml(tlsInfo.Issuer)));
      if (tlsInfo.Subject) rows.push(row('Subject:', escapeHtml(tlsInfo.Subject)));
      if (tlsInfo.NotBefore) rows.push(row('Valid from:', escapeHtml(tlsInfo.NotBefore)));
      if (tlsInfo.NotAfter) rows.push(row('Valid until:', escapeHtml(tlsInfo.NotAfter)));
      if (tlsInfo.SANs && Array.isArray(tlsInfo.SANs)) rows.push(row('SANs:', escapeHtml(tlsInfo.SANs.join(', '))));
      if (details.tls_error) rows.push(row('TLS error:', escapeHtml(details.tls_error)));
    }
    elTLS.innerHTML = `<div class="kvs">${rows.join('')}</div>`;

    // Content heuristics
    const hits = details.keyword_hits || [];
    const jwtLike = details.jwt_like_param ? 'yes' : 'no';
    const b64Like = details.base64_like_param ? 'yes' : 'no';
    const contentRows = [];
    if (hits && hits.length) contentRows.push(row('Keywords matched:', escapeHtml(hits.join(', '))));
    contentRows.push(row('JWT-like parameter detected:', escapeHtml(jwtLike)));
    contentRows.push(row('Base64-like parameter detected:', escapeHtml(b64Like)));
    if (details.brand_lookalike) {
      try {
        const b = details.brand_lookalike;
        contentRows.push(row('Brand lookalike:', `${escapeHtml(b.brand || '')} (score: ${escapeHtml(String(b.score || b.Score || ''))})`));
      } catch {}
    }
    elContent.innerHTML = `<div class="kvs">${contentRows.join('')}</div>`;

    // Reputation & allowlist
    const repRows = [];
    repRows.push(row('Allowlisted:', escapeHtml(details.allowlisted ? 'true' : 'false')));
    if (details.whois_succeeded) repRows.push(row('Whois check:', 'succeeded'));
    if (details.subfinder_succeeded!=null) repRows.push(row('Subfinder:', escapeHtml(details.subfinder_succeeded ? 'succeeded' : 'failed')));
    if (details.subdomain_policy) repRows.push(row('Subdomain policy:', escapeHtml(String(details.subdomain_policy))));
    if (details.subdomain_count!=null) repRows.push(row('Subdomain count:', escapeHtml(String(details.subdomain_count))));
    elRep.innerHTML = `<div class="kvs">${repRows.join('')}</div>`;

    // Debug
    const debugLines = [];
    const keysToShow = [
      'debug_early_host','debug_host','debug_base_domain','debug_early_base_domain',
      'shortener_expand_error'
    ];
    keysToShow.forEach(k=>{ if (details[k]!=null) debugLines.push(`${k}: ${String(details[k])}`); });
    elDebug.textContent = debugLines.length ? debugLines.join('\n') : 'No debug info.';
  }

  function escapeHtml(s){ return String(s).replace(/[&<>"']/g, c=>({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c])); }
  function escapeAttr(s){ return String(s).replace(/"/g,'&quot;'); }

  async function callAnalyze(apiBase, apiKey, url) {
    const res = await fetch(apiBase + '/api/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Api-Key': apiKey || ''
      },
      body: JSON.stringify({ url })
    });
    if (!res.ok) {
      const text = await res.text();
      throw new Error(res.status + ' ' + res.statusText + ' - ' + text);
    }
    return res.json();
  }

  btn.addEventListener('click', async () => {
    const apiKey = keyInput.value.trim();
    const url = urlInput.value.trim();
    const apiBase = window.location.origin;
    const verbose = verboseToggle.checked;
    // Reset UI
    elSummary.innerHTML = 'Analyzing...';
    elMeta.innerHTML = '';
    elTLS.innerHTML = '';
    elChain.innerHTML = '';
    elContent.innerHTML = '';
    elRep.innerHTML = '';
    elDebug.textContent = '';
    elVerboseBlock.classList.toggle('hidden', !verbose);

    if (!url) {
      elSummary.textContent = 'Please enter a URL';
      return;
    }
    try {
      const res = await callAnalyze(apiBase, apiKey, url);
      renderSummary(res);
      if (verbose) renderVerbose(res);
    } catch (e) {
      elSummary.innerHTML = `<div class="error">${escapeHtml(e.message)}</div>`;
    }
  });
})();
