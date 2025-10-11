(function(){
  const btn = document.getElementById('analyze');
  const out = document.getElementById('output');
  const urlInput = document.getElementById('url');
  const keyInput = document.getElementById('apikey');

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
    if (!url) {
      out.textContent = 'Please enter a URL';
      return;
    }
    out.textContent = 'Analyzing...';
    try {
      const res = await callAnalyze(apiBase, apiKey, url);
      out.textContent = JSON.stringify(res, null, 2);
    } catch (e) {
      out.textContent = 'Error: ' + e.message;
    }
  });
})();
